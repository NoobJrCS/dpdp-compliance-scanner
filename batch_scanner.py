# batch_scanner.py
# ---------------------------------------------------------------------------
# DPDP Compliance Scanner — Batch Multi-Site Scanning Manager
#
# Provides sequential batch auditing across multiple target domains with
# real-time SSE queue updates, consolidated CSV scorecard export, and a
# single-click ZIP bundle containing all generated PDF audit reports.
# ---------------------------------------------------------------------------

import csv
import io
import json
import logging
import queue
import re
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from utils_paths import get_reports_dir, send_os_notification
from history_db import save_scan, compute_remediation_diff

logger = logging.getLogger(__name__)

# Global thread-safe batch storage
_BATCHES: Dict[str, dict] = {}
_BATCH_LOCK = threading.Lock()
_BATCH_LISTENERS: Dict[str, List[queue.Queue]] = {}


def clean_domain(raw: str) -> str:
    """Extracts clean hostname from user input, URL, or CSV entry."""
    s = raw.strip()
    if not s:
        return ""
    if not s.startswith(("http://", "https://")):
        s = "https://" + s
    try:
        parsed = urlparse(s)
        host = parsed.hostname or s
        return host.lower().replace("www.", "").strip("/")
    except Exception:
        return raw.strip().lower()


class BatchManager:
    @staticmethod
    def create_batch(domains_input: List[str], prospecting_mode: bool = True) -> str:
        # Clean and deduplicate while preserving input order
        cleaned = []
        seen = set()
        for d in domains_input:
            cd = clean_domain(d)
            if cd and cd not in seen and "." in cd:
                seen.add(cd)
                cleaned.append(cd)

        batch_id = f"batch_{int(time.time())}_{len(cleaned)}"
        batch_record = {
            "batch_id": batch_id,
            "created_at": datetime.now().isoformat(),
            "status": "queued",  # queued | running | done | error
            "total": len(cleaned),
            "completed": 0,
            "current_index": 0,
            "current_domain": "",
            "current_stage": "Initializing",
            "prospecting_mode": prospecting_mode,
            "domains": cleaned,
            "results": [],
            "error": None
        }

        with _BATCH_LOCK:
            _BATCHES[batch_id] = batch_record
            _BATCH_LISTENERS[batch_id] = []

        # Start sequential execution in daemon thread
        worker = threading.Thread(target=BatchManager._execute_batch, args=(batch_id,), daemon=True)
        worker.start()

        return batch_id

    @staticmethod
    def get_batch(batch_id: str) -> Optional[dict]:
        with _BATCH_LOCK:
            return _BATCHES.get(batch_id)

    @staticmethod
    def subscribe(batch_id: str) -> queue.Queue:
        q = queue.Queue(maxsize=100)
        with _BATCH_LOCK:
            if batch_id in _BATCH_LISTENERS:
                _BATCH_LISTENERS[batch_id].append(q)
        return q

    @staticmethod
    def unsubscribe(batch_id: str, q: queue.Queue):
        with _BATCH_LOCK:
            listeners = _BATCH_LISTENERS.get(batch_id, [])
            if q in listeners:
                listeners.remove(q)

    @staticmethod
    def _push_event(batch_id: str, event_type: str, data: dict):
        payload = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
        with _BATCH_LOCK:
            listeners = list(_BATCH_LISTENERS.get(batch_id, []))
        for q in listeners:
            try:
                q.put_nowait(payload)
            except Exception:
                pass

    @staticmethod
    def _execute_batch(batch_id: str):
        # Local imports to avoid circular dependencies
        from crawler import run_crawler, fetch_page, normalize_url
        from auditor import run_audit, get_verification_result
        from scorer import generate_score_report
        from reporter import generate_pdf_report, generate_executive_pitch_pdf
        from tracker_audit import audit_page

        with _BATCH_LOCK:
            batch = _BATCHES.get(batch_id)
            if not batch:
                return
            batch["status"] = "running"

        BatchManager._push_event(batch_id, "batch_started", {
            "batch_id": batch_id,
            "total": batch["total"]
        })

        domains = batch["domains"]
        prospecting_mode = batch["prospecting_mode"]

        for idx, domain in enumerate(domains):
            with _BATCH_LOCK:
                batch["current_index"] = idx + 1
                batch["current_domain"] = domain
                batch["current_stage"] = "Scanning"

            BatchManager._push_event(batch_id, "domain_started", {
                "index": idx + 1,
                "total": len(domains),
                "domain": domain
            })

            domain_result = {
                "domain": domain,
                "status": "pending",
                "score": 0,
                "grade": "F",
                "risk_level": "Unknown",
                "critical_count": 0,
                "trackers_count": 0,
                "cross_border_count": 0,
                "jurisdictions": "",
                "cmp_status": "None",
                "dpo_status": "Missing",
                "pdf_path": None,
                "pitch_pdf_path": None,
                "error": None
            }

            try:
                scan_start = time.time()
                # 1. Crawl
                crawl_result = run_crawler(domain, max_pages=6)

                # Check if bot challenge or blocked
                if crawl_result.get("is_challenge_gate") or len(crawl_result.get("pages_found", {})) == 0:
                    domain_result["status"] = "inconclusive"
                    domain_result["error"] = crawl_result.get("blocked_reason") or "Robots / Bot challenge gate"
                else:
                    # 2. Passive Tracker & CMP Audit
                    passive_audit = None
                    try:
                        passive_audit = audit_page(domain, settle_ms=2500)
                    except Exception as pe:
                        logger.warning(f"Passive audit error for {domain}: {pe}")

                    # 3. Homepage HTML
                    homepage_html = fetch_page(normalize_url(domain)) or ""

                    # 4. Rules Audit
                    audit_results = run_audit(crawl_result, homepage_html, prospecting_mode=prospecting_mode, passive_audit=passive_audit)

                    # 5. Verification
                    verification = get_verification_result(audit_results, domain, prospecting_mode=prospecting_mode)

                    # 6. Scoring
                    duration = round(time.time() - scan_start, 1)
                    report = generate_score_report(
                        crawl_result,
                        audit_results,
                        duration,
                        verification,
                        passive_audit_result=passive_audit
                    )

                    batch_job_id = f"{batch_id}_{idx + 1}"
                    try:
                        report["remediation_diff"] = compute_remediation_diff(domain, report, current_job_id=batch_job_id)
                    except Exception:
                        pass

                    # 7. Generate PDFs
                    pdf_path = None
                    pitch_path = None
                    try:
                        pdf_path = generate_pdf_report(report)
                    except Exception as e:
                        logger.warning(f"Could not generate comprehensive PDF for {domain}: {e}")

                    try:
                        pitch_path = generate_executive_pitch_pdf(report)
                    except Exception as e:
                        logger.warning(f"Could not generate executive pitch PDF for {domain}: {e}")

                    # Populate summary row
                    summary = report.get("summary", {})
                    pa = passive_audit or {}
                    cb = pa.get("cross_border_transfers", {}).get("summary", {})
                    cmp_res = pa.get("post_consent_audit", {})
                    dpo_chk = report.get("checks", {}).get("DPDP-03", {})

                    domain_result["status"] = "ok"
                    domain_result["score"] = report.get("risk_score", 0)
                    domain_result["grade"] = report.get("risk_grade", "F")
                    domain_result["risk_level"] = report.get("risk_level", "High")
                    domain_result["critical_count"] = summary.get("critical_failures", 0)
                    domain_result["trackers_count"] = len(pa.get("tracker_requests", []))
                    domain_result["cross_border_count"] = cb.get("cross_border_count", 0)
                    domain_result["jurisdictions"] = ", ".join(j["country_code"] for j in cb.get("jurisdictions", []))
                    domain_result["cmp_status"] = cmp_res.get("verdict", "No CMP")
                    domain_result["dpo_status"] = "Published" if dpo_chk.get("passed") else "Missing"
                    domain_result["pdf_path"] = pdf_path
                    domain_result["pitch_pdf_path"] = pitch_path

                    try:
                        save_scan(
                            job_id=batch_job_id,
                            domain=domain,
                            report=report,
                            pdf_path=pdf_path,
                            pitch_pdf_path=pitch_path,
                            evidence_json_path=(passive_audit or {}).get("evidence_json_path"),
                        )
                    except Exception as hbe:
                        logger.warning(f"History DB save skipped for {domain}: {hbe}")

            except Exception as ex:
                domain_result["status"] = "error"
                domain_result["error"] = str(ex)

            with _BATCH_LOCK:
                batch["completed"] += 1
                batch["results"].append(domain_result)

            BatchManager._push_event(batch_id, "domain_completed", {
                "index": idx + 1,
                "total": len(domains),
                "domain": domain,
                "result": domain_result
            })

            # Polite queue interval between audits
            time.sleep(1.0)

        with _BATCH_LOCK:
            batch["status"] = "done"
            batch["current_stage"] = "Done"

        try:
            send_os_notification(
                "Batch DPDP Audit Complete",
                f"Successfully audited {batch['completed']}/{batch['total']} websites."
            )
        except Exception:
            pass

        BatchManager._push_event(batch_id, "batch_done", {
            "batch_id": batch_id,
            "total": batch["total"],
            "completed": batch["completed"],
            "results": batch["results"]
        })

    @staticmethod
    def generate_batch_csv(batch_id: str) -> Path:
        with _BATCH_LOCK:
            batch = _BATCHES.get(batch_id)
        if not batch:
            raise ValueError(f"Batch {batch_id} not found")

        reports_dir = get_reports_dir()
        reports_dir.mkdir(parents=True, exist_ok=True)
        csv_path = reports_dir / f"batch_summary_{batch_id}.csv"

        fieldnames = [
            "Domain", "Status", "Risk Score", "Grade", "Risk Level",
            "Critical Violations", "Pre-Consent Trackers", "Cross-Border Flows",
            "Destination Jurisdictions", "CMP Consent Status", "Grievance Officer",
            "Error", "Scan Timestamp"
        ]

        with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in batch.get("results", []):
                writer.writerow({
                    "Domain": r.get("domain"),
                    "Status": r.get("status"),
                    "Risk Score": r.get("score") if r.get("status") == "ok" else "N/A",
                    "Grade": r.get("grade") if r.get("status") == "ok" else "N/A",
                    "Risk Level": r.get("risk_level") if r.get("status") == "ok" else "N/A",
                    "Critical Violations": r.get("critical_count"),
                    "Pre-Consent Trackers": r.get("trackers_count"),
                    "Cross-Border Flows": r.get("cross_border_count"),
                    "Destination Jurisdictions": r.get("jurisdictions"),
                    "CMP Consent Status": r.get("cmp_status"),
                    "Grievance Officer": r.get("dpo_status"),
                    "Error": r.get("error") or "",
                    "Scan Timestamp": batch.get("created_at")
                })

        return csv_path

    @staticmethod
    def generate_batch_zip(batch_id: str) -> Path:
        with _BATCH_LOCK:
            batch = _BATCHES.get(batch_id)
        if not batch:
            raise ValueError(f"Batch {batch_id} not found")

        reports_dir = get_reports_dir()
        reports_dir.mkdir(parents=True, exist_ok=True)
        zip_path = reports_dir / f"batch_reports_bundle_{batch_id}.zip"

        # Generate CSV summary first so it's included inside the zip
        csv_path = BatchManager.generate_batch_csv(batch_id)

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            if csv_path.exists():
                zf.write(csv_path, arcname="Consolidated_Batch_Summary.csv")

            for r in batch.get("results", []):
                domain = r.get("domain", "site").replace(".", "_")
                # Add Comprehensive Technical PDF
                pdf = r.get("pdf_path")
                if pdf and Path(pdf).exists():
                    zf.write(pdf, arcname=f"Comprehensive_Audits/Audit_{domain}.pdf")

                # Add 1-Page Executive Pitch PDF
                pitch = r.get("pitch_pdf_path")
                if pitch and Path(pitch).exists():
                    zf.write(pitch, arcname=f"Executive_Pitch_1Page/Executive_Pitch_{domain}.pdf")

        return zip_path
