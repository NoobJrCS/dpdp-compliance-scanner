# app.py
# ---------------------------------------------------------------
# DPDP Compliance Scanner — Flask Web Interface
#
# Routes:
#   GET  /                      Main page
#   POST /scan                  Start a new scan, returns job_id
#   GET  /progress/<job_id>     SSE stream of real-time progress
#   GET  /result/<job_id>       JSON result for a completed scan
#   GET  /download/<job_id>     Download the generated PDF
#   GET  /history               List of recent scans
# ---------------------------------------------------------------

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import os
import uuid
import json
import queue
import threading
import traceback
from datetime import datetime
from pathlib import Path
from flask import (
    Flask, render_template, request, jsonify,
    Response, send_file, stream_with_context
)

# Import your existing scanner pipeline
from crawler  import run_crawler, fetch_page, normalize_url
from auditor  import run_audit, get_verification_result
from scorer   import generate_score_report
from reporter import generate_pdf_report, generate_executive_pitch_pdf
from tracker_audit import audit_page
from batch_scanner import BatchManager
from branding_manager import get_branding, save_branding, reset_branding
import history_db

from utils_paths import get_resource_path, get_reports_dir, open_folder_in_file_manager, send_os_notification

history_db.init_db()

app = Flask(
    __name__,
    template_folder=str(get_resource_path("templates")),
    static_folder=str(get_resource_path("static"))
)

# ---------------------------------------------------------------
# IN-MEMORY JOB STORE
# Stores scan state, progress messages, and results per job_id.
# In production you'd use Redis, but for a college project this
# works perfectly — data persists as long as the server is running.
# ---------------------------------------------------------------
jobs = {}          # job_id → job dict
jobs_lock = threading.Lock()

# How many recent scans to keep in history
MAX_HISTORY = 20



def _get_job_or_persisted(job_id: str):
    """Looks up a job in active memory first, then falls back to SQLite scan history."""
    with jobs_lock:
        job = jobs.get(job_id)
    if job:
        return job
    return history_db.get_scan(job_id)


def _format_ui_result_payload(job_id: str, report: dict, duration: float | None = None) -> dict:
    """Formats a report dictionary into the unified UI SSE / API result payload."""
    verification = report.get("verification") or {}
    pa = report.get("passive_audit") or {}
    summary = report.get("summary") or {}
    breakdown = report.get("score_breakdown") or {}
    return {
        "job_id":     job_id,
        "score":      report.get("risk_score", 0),
        "grade":      report.get("risk_grade", "F"),
        "risk_level": report.get("risk_level", "Unaudited"),
        "color":      report.get("grade_color", "#ef4444"),
        "passed":     summary.get("passed", 0),
        "failed":     summary.get("failed", 0),
        "total":      summary.get("total_checks", 0),
        "critical":   summary.get("critical_failures", 0),
        "high":       summary.get("high_failures", 0),
        "medium":     summary.get("medium_failures", 0),
        "target_url": report.get("target_url", ""),
        "scan_date":  report.get("scan_date", ""),
        "duration":   duration if duration is not None else report.get("scan_duration_seconds", 0),
        "verification_verdict": verification.get("overall_verdict") if verification else None,
        "deductions": (breakdown.get("deductions") or [])[:5],
        "checks":     {
            k: {"label": v.get("label", k), "passed": bool(v.get("passed")), "severity": v.get("severity", "Medium")}
            for k, v in (report.get("checks") or {}).items()
            if isinstance(v, dict)
        },
        "passive_audit":    pa if pa else None,
        "retention_audit":  report.get("retention_audit"),
        "children_audit":   report.get("children_audit"),
        "dsar_audit":       report.get("dsar_audit"),
        "remediation_diff": report.get("remediation_diff"),
        "branding":         report.get("branding"),
        "evidence_available": bool(pa.get("evidence_json_path") and Path(pa.get("evidence_json_path")).exists()),
    }

def create_job(domain: str) -> str:
    """Create a new scan job and return its ID."""
    job_id = str(uuid.uuid4())[:8]   # Short 8-char ID e.g. "a3f9c12e"
    with jobs_lock:
        jobs[job_id] = {
            "id":         job_id,
            "domain":     domain,
            "status":     "queued",    # queued | running | done | error
            "created_at": datetime.now().isoformat(),
            "progress":   queue.Queue(),  # SSE message queue
            "report":     None,
            "pdf_path":   None,
            "error":      None
        }
    return job_id


def push(job_id: str, event: str, data: dict):
    """
    Push a Server-Sent Event message into the job's queue.
    The SSE stream endpoint reads from this queue and forwards
    each message to the browser in real time.

    event types:
        progress  — status update message (shown in the UI log)
        result    — final scan results (triggers UI update)
        error     — something went wrong
    """
    with jobs_lock:
        if job_id in jobs:
            jobs[job_id]["progress"].put({
                "event": event,
                "data":  json.dumps(data)
            })


def run_scan(job_id: str, domain: str, client_mode: bool = False):
    """
    The full scanner pipeline, run in a background thread.
    Pushes progress events to the SSE queue at each stage.
    """
    import time
    scan_start = time.time()
    prospecting_mode = not client_mode

    try:
        with jobs_lock:
            jobs[job_id]["status"] = "running"

        # ── STAGE 1: Crawl ──────────────────────────────────────
        push(job_id, "progress", {
            "stage":   "crawl",
            "message": f"🌐 Checking robots.txt and crawling {domain}...",
            "percent": 10
        })

        crawl_result = run_crawler(domain)

        if crawl_result.get("blocked"):
            reason = crawl_result.get("blocked_reason", "Site is protected by bot detection or disallowed by robots.txt.")
            push(job_id, "progress", {
                "stage":   "crawl",
                "message": f"⚠️ Scan inconclusive: {reason}",
                "percent": 100
            })
            push(job_id, "inconclusive", {
                "domain": domain,
                "message": f"Scan inconclusive for {domain}",
                "reason": reason,
                "detail": (
                    "The automated scanner was stopped because robots.txt disallows crawling, "
                    "or the site was intercepted by a bot-detection challenge (e.g. Akamai, Cloudflare, or WAF). "
                    "Automated audit results cannot be guaranteed without human browser verification."
                )
            })
            with jobs_lock:
                jobs[job_id]["status"] = "inconclusive"
                jobs[job_id]["error"]  = reason
            return

        pages_found = len(crawl_result.get("pages_found", {}))
        if pages_found == 0:
            msg = crawl_result.get("blocked_reason") or "No compliance pages (Privacy Policy, Terms) could be retrieved."
            push(job_id, "progress", {
                "stage":   "crawl",
                "message": f"⚠️ Scan inconclusive: {msg}",
                "percent": 100
            })
            push(job_id, "inconclusive", {
                "domain": domain,
                "message": f"Scan inconclusive for {domain}",
                "reason": msg,
                "detail": (
                    "No privacy policy or legal pages could be extracted. "
                    "Automated audit cannot evaluate compliance on 0 pages. "
                    "Verify the target URL or check if the site is blocking automated access."
                )
            })
            with jobs_lock:
                jobs[job_id]["status"] = "inconclusive"
                jobs[job_id]["error"]  = msg
            return

        push(job_id, "progress", {
            "stage":   "crawl",
            "message": f"✓ Crawl complete — {pages_found} compliance page(s) found",
            "percent": 25
        })

        # ── STAGE 2: Passive Pre-Consent Tracker & Security Audit ──
        push(job_id, "progress", {
            "stage":   "tracker",
            "message": "🕵️ Scanning pre-consent trackers and security headers...",
            "percent": 30
        })

        passive_audit = None
        try:
            passive_audit = audit_page(domain, settle_ms=2500)
            if passive_audit.get("status") == "inconclusive":
                push(job_id, "progress", {
                    "stage":   "tracker",
                    "message": "⚠️ Passive audit inconclusive (bot challenge detected)",
                    "percent": 38
                })
            else:
                tr_cnt = len(passive_audit.get("tracker_requests", []))
                ck_cnt = len(passive_audit.get("cookie_issues", []))
                hd_cnt = len(passive_audit.get("missing_headers", []))
                push(job_id, "progress", {
                    "stage":   "tracker",
                    "message": f"✓ Found {tr_cnt} tracker(s), {ck_cnt} cookie issue(s), {hd_cnt} missing header(s)",
                    "percent": 38
                })
        except Exception as e:
            push(job_id, "progress", {
                "stage":   "tracker",
                "message": f"⚠️ Passive audit skipped: {e}",
                "percent": 38
            })

        # ── STAGE 3: Homepage HTML for DPDP-05 ──────────────────
        push(job_id, "progress", {
            "stage":   "crawl",
            "message": "🍪 Checking cookie consent banner...",
            "percent": 42
        })

        homepage_html = fetch_page(normalize_url(domain)) or ""

        # ── STAGE 4: Audit ──────────────────────────────────────
        push(job_id, "progress", {
            "stage":   "audit",
            "message": "🔍 Running 12 DPDP compliance checks...",
            "percent": 50
        })

        audit_results = run_audit(crawl_result, homepage_html, prospecting_mode=prospecting_mode, passive_audit=passive_audit)

        passed = sum(1 for r in audit_results.values() if r["passed"])
        failed = len(audit_results) - passed

        push(job_id, "progress", {
            "stage":   "audit",
            "message": f"✓ Audit complete — {passed} passed, {failed} failed",
            "percent": 60
        })

        # ── STAGE 5: Contact Verification ───────────────────────
        verify_msg = (
            "🔎 Verifying contact authenticity (DNS, MX, Wayback Machine — prospecting mode)..."
            if prospecting_mode else
            "🔎 Verifying contact authenticity (DNS, MX, SMTP socket probe, Wayback Machine — client mode)..."
        )
        push(job_id, "progress", {
            "stage":   "verify",
            "message": verify_msg,
            "percent": 65
        })

        base_url            = crawl_result.get("base_url", "")
        verification_result = get_verification_result(base_url)

        if verification_result:
            verdict = verification_result.get("overall_verdict", "unverified")
            verdict_labels = {
                "authentic":         "✓ Contacts appear genuine",
                "suspicious":        "⚠ Contacts have concerns",
                "fake_detected":     "✗ Placeholder contacts detected",
                "no_contacts_found": "? No contact details found",
            }
            push(job_id, "progress", {
                "stage":   "verify",
                "message": f"✓ Verification complete — {verdict_labels.get(verdict, verdict)}",
                "percent": 75
            })

        # ── STAGE 6: Score ──────────────────────────────────────
        push(job_id, "progress", {
            "stage":   "score",
            "message": "📊 Calculating risk score and grade...",
            "percent": 80
        })

        scan_duration = time.time() - scan_start
        report = generate_score_report(
            crawl_result,
            audit_results,
            scan_duration,
            verification_result,
            passive_audit_result=passive_audit
        )

        push(job_id, "progress", {
            "stage":   "score",
            "message": (
                f"✓ Score: {report['risk_score']}/100 "
                f"(Grade {report['risk_grade']} — {report['risk_level']})"
            ),
            "percent": 88
        })

        # Compute Before vs. After remediation delta against prior SQLite scan
        try:
            report["remediation_diff"] = history_db.compute_remediation_diff(
                domain, report, current_job_id=job_id
            )
        except Exception as de:
            print(f"[WARN] Diff calculation skipped: {de}")

        # ── STAGE 6: PDF Report ─────────────────────────────────
        push(job_id, "progress", {
            "stage":   "report",
            "message": "📄 Generating PDF audit report...",
            "percent": 92
        })

        pdf_path = generate_pdf_report(report)
        pitch_pdf_path = None
        try:
            pitch_pdf_path = generate_executive_pitch_pdf(report)
        except Exception as pe:
            print(f"[WARN] Failed to generate 1-page executive pitch PDF: {pe}")

        push(job_id, "progress", {
            "stage":   "report",
            "message": "✓ PDF reports generated successfully",
            "percent": 98
        })

        # ── DONE ────────────────────────────────────────────────
        total_time = round(time.time() - scan_start, 1)

        ev_json_path = (passive_audit or {}).get("evidence_json_path")
        with jobs_lock:
            jobs[job_id]["status"]             = "done"
            jobs[job_id]["report"]             = report
            jobs[job_id]["pdf_path"]           = pdf_path
            jobs[job_id]["pitch_pdf_path"]     = pitch_pdf_path
            jobs[job_id]["evidence_json_path"] = ev_json_path

        try:
            history_db.save_scan(
                job_id=job_id,
                domain=domain,
                report=report,
                pdf_path=pdf_path,
                pitch_pdf_path=pitch_pdf_path,
                evidence_json_path=ev_json_path,
            )
        except Exception as hbe:
            print(f"[WARN] Could not persist scan to SQLite history: {hbe}")

        try:
            send_os_notification(
                "DPDP Audit Complete",
                f"Audit finished for {domain}: Grade {report['risk_grade']} ({report['risk_score']}/100)"
            )
        except Exception:
            pass

        push(job_id, "progress", {
            "stage":   "done",
            "message": f"✓ Scan complete in {total_time}s",
            "percent": 100
        })

        # Push the final result event — triggers the UI results panel
        push(job_id, "result", _format_ui_result_payload(job_id, report, duration=total_time))

    except Exception as e:
        error_msg = str(e)
        tb        = traceback.format_exc()
        print(f"[ERROR] Scan {job_id} failed: {error_msg}\n{tb}")

        with jobs_lock:
            jobs[job_id]["status"] = "error"
            jobs[job_id]["error"]  = error_msg

        push(job_id, "scan_error", {
            "message": f"Scan failed: {error_msg}",
            "detail":  tb
        })


# ---------------------------------------------------------------
# ROUTES
# ---------------------------------------------------------------

@app.route("/")
def index():
    """Serve the main scanner page."""
    recent = history_db.get_recent_scans(limit=MAX_HISTORY)
    return render_template("index.html", recent_scans=recent)


@app.route("/scan", methods=["POST"])
def start_scan():
    """
    Accepts a domain from the form, creates a job, starts the
    scan in a background thread, and returns the job_id.
    """
    data   = request.get_json() or {}
    domain = data.get("domain", "").strip()

    if not domain:
        return jsonify({"error": "Domain is required"}), 400

    # Basic domain validation
    domain = domain.replace("https://", "").replace("http://", "").rstrip("/")
    if not domain or " " in domain:
        return jsonify({"error": "Invalid domain format"}), 400

    job_id = create_job(domain)

    client_mode = bool(data.get("client_mode", False))

    # Start scan in background thread so the response returns immediately
    thread = threading.Thread(
        target=run_scan,
        args=(job_id, domain, client_mode),
        daemon=True
    )
    thread.start()

    return jsonify({"job_id": job_id, "domain": domain, "client_mode": client_mode})


@app.route("/progress/<job_id>")
def progress_stream(job_id: str):
    """
    Server-Sent Events endpoint.
    The browser connects here and receives a stream of progress
    events in real time as the scan runs in the background thread.

    SSE format (required by the spec):
        event: <event_type>\n
        data: <json_string>\n\n
    """
    with jobs_lock:
        if job_id not in jobs:
            return jsonify({"error": "Job not found"}), 404

    def generate():
        # Send an initial ping so the browser knows the connection is open
        yield "event: ping\ndata: {}\n\n"

        job_queue = jobs[job_id]["progress"]

        while True:
            try:
                # Block for up to 1 second waiting for a message
                msg = job_queue.get(timeout=1)
                yield f"event: {msg['event']}\ndata: {msg['data']}\n\n"

                # Stop streaming once the scan is done, inconclusive, or errored
                if msg["event"] in ("result", "inconclusive", "scan_error"):
                    break

            except queue.Empty:
                # No message yet — send a keepalive comment to prevent timeout
                yield ": keepalive\n\n"

                # Check if job finished without sending result event
                with jobs_lock:
                    status = jobs.get(job_id, {}).get("status")
                if status in ("done", "error", "inconclusive"):
                    break

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":    "no-cache",
            "X-Accel-Buffering": "no"   # Disable Nginx buffering if behind a proxy
        }
    )


@app.route("/result/<job_id>")
def get_result(job_id: str):
    """Returns the full JSON report for a completed scan."""
    job = _get_job_or_persisted(job_id)

    if not job:
        return jsonify({"error": "Job not found"}), 404

    if job["status"] == "running":
        return jsonify({"status": "running"}), 202

    if job["status"] == "error":
        return jsonify({"error": job["error"]}), 500

    if job["report"]:
        return jsonify(job["report"])

    return jsonify({"error": "No result available"}), 404


@app.route("/download/<job_id>")
def download_pdf(job_id: str):
    """Serves the generated PDF for download."""
    job = _get_job_or_persisted(job_id)

    if not job:
        return jsonify({"error": "Job not found"}), 404

    if job["status"] != "done" or not job["pdf_path"]:
        return jsonify({"error": "PDF not ready yet"}), 404

    pdf_path = Path(job["pdf_path"])
    if not pdf_path.exists():
        return jsonify({"error": "PDF file not found on disk"}), 404

    domain_slug = job["domain"].replace(".", "_")
    filename    = f"DPDP_Audit_{domain_slug}.pdf"

    return send_file(
        str(pdf_path),
        as_attachment=True,
        download_name=filename,
        mimetype="application/pdf"
    )


@app.route("/download-pitch/<job_id>")
def download_pitch_pdf(job_id: str):
    """Serves the generated 1-page executive pitch PDF for download."""
    job = _get_job_or_persisted(job_id)

    if not job:
        return jsonify({"error": "Job not found"}), 404

    if job["status"] != "done" or not job.get("pitch_pdf_path"):
        return jsonify({"error": "Executive Pitch PDF not ready yet"}), 404

    pdf_path = Path(job["pitch_pdf_path"])
    if not pdf_path.exists():
        return jsonify({"error": "Pitch PDF file not found on disk"}), 404

    domain_slug = job["domain"].replace(".", "_")
    filename    = f"DPDP_Executive_Pitch_{domain_slug}.pdf"

    return send_file(
        str(pdf_path),
        as_attachment=True,
        download_name=filename,
        mimetype="application/pdf"
    )




@app.route("/preview/<job_id>")
def preview_pdf(job_id: str):
    """Serves the requested PDF inline for in-app preview modal iframe."""
    pdf_type = request.args.get("type", "pitch")  # 'pitch' or 'full'
    job = _get_job_or_persisted(job_id)

    if not job:
        return jsonify({"error": "Job not found"}), 404

    target_path = job.get("pitch_pdf_path") if pdf_type == "pitch" else job.get("pdf_path")
    if not target_path:
        return jsonify({"error": f"{pdf_type.capitalize()} PDF not ready yet"}), 404

    p = Path(target_path)
    if not p.exists():
        return jsonify({"error": "PDF file not found on disk"}), 404

    return send_file(
        str(p),
        as_attachment=False,
        mimetype="application/pdf"
    )


@app.route("/api/settings/branding", methods=["GET", "POST"])
def settings_branding():
    """Retrieves or updates white-label firm branding settings."""
    if request.method == "GET":
        return jsonify(get_branding())

    data = request.get_json(silent=True) or {}
    updated = save_branding(data)
    return jsonify({"status": "ok", "branding": updated})


@app.route("/api/settings/branding/reset", methods=["POST"])
def settings_branding_reset():
    """Resets white-label firm branding to defaults."""
    res = reset_branding()
    return jsonify({"status": "ok", "branding": res})


@app.route("/api/notify", methods=["POST"])
def trigger_notification():
    """Triggers an OS notification for scan or batch completion."""
    data = request.get_json(silent=True) or {}
    title = data.get("title", "DPDP Compliance Scanner")
    msg = data.get("message", "Scan operation completed successfully.")
    try:
        send_os_notification(title, msg)
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500
    return jsonify({"status": "ok"})

# ── BATCH MULTI-SITE SCANNING ROUTES ─────────────────────────────

@app.route("/scan-batch", methods=["POST"])
def scan_batch():
    """Starts a batch audit across multiple target domains."""
    data = request.get_json(silent=True) or {}
    domains_input = data.get("domains", [])
    prospecting_mode = data.get("prospecting_mode", True)

    if isinstance(domains_input, str):
        domains_input = [d.strip() for d in domains_input.splitlines() if d.strip()]

    if not domains_input:
        return jsonify({"error": "No domains provided for batch scan"}), 400

    batch_id = BatchManager.create_batch(domains_input, prospecting_mode=prospecting_mode)
    return jsonify({"batch_id": batch_id, "total": len(domains_input)}), 202


@app.route("/progress-batch/<batch_id>")
def progress_batch_stream(batch_id: str):
    """Server-Sent Events endpoint streaming batch scan progress."""
    batch = BatchManager.get_batch(batch_id)
    if not batch:
        return jsonify({"error": "Batch not found"}), 404

    q = BatchManager.subscribe(batch_id)

    def event_stream():
        try:
            init_payload = {
                "batch_id": batch_id,
                "status": batch["status"],
                "total": batch["total"],
                "completed": batch["completed"],
                "current_domain": batch["current_domain"],
                "results": batch["results"]
            }
            yield f"event: batch_state\ndata: {json.dumps(init_payload)}\n\n"

            while True:
                try:
                    msg = q.get(timeout=25.0)
                    yield msg
                except queue.Empty:
                    yield ": ping\n\n"
        except GeneratorExit:
            BatchManager.unsubscribe(batch_id, q)

    return Response(
        event_stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive"
        }
    )


@app.route("/download-batch-csv/<batch_id>")
def download_batch_csv(batch_id: str):
    """Serves the consolidated CSV summary for a batch."""
    try:
        csv_path = BatchManager.generate_batch_csv(batch_id)
        return send_file(
            str(csv_path),
            as_attachment=True,
            download_name=f"DPDP_Batch_Summary_{batch_id}.csv",
            mimetype="text/csv"
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 404


@app.route("/download-batch-zip/<batch_id>")
def download_batch_zip(batch_id: str):
    """Serves the zipped bundle of all generated PDFs and CSV summary."""
    try:
        zip_path = BatchManager.generate_batch_zip(batch_id)
        return send_file(
            str(zip_path),
            as_attachment=True,
            download_name=f"DPDP_Audit_Bundle_{batch_id}.zip",
            mimetype="application/zip"
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 404


@app.route("/history")
@app.route("/api/history")
def history():
    """Returns persistent recent scan history from SQLite."""
    return jsonify(history_db.get_recent_scans(limit=MAX_HISTORY))


@app.route("/api/history/<job_id>", methods=["GET", "DELETE"])
def history_item(job_id: str):
    """Loads a persisted historical scan in UI format or deletes it."""
    if request.method == "DELETE":
        ok = history_db.delete_scan(job_id)
        if not ok:
            return jsonify({"error": "Scan record not found"}), 404
        return jsonify({"status": "deleted"})

    job = _get_job_or_persisted(job_id)
    if not job or not job.get("report"):
        return jsonify({"error": "Historical scan not found"}), 404

    payload = _format_ui_result_payload(job_id, job["report"])
    return jsonify(payload)


@app.route("/download-evidence/<job_id>")
def download_evidence_json(job_id: str):
    """Serves the raw forensic network telemetry JSON bundle."""
    job = _get_job_or_persisted(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    ev_path = job.get("evidence_json_path") or ((job.get("report") or {}).get("passive_audit") or {}).get("evidence_json_path")
    if not ev_path:
        return jsonify({"error": "Telemetry evidence log not available for this scan"}), 404

    p = Path(ev_path)
    if not p.exists():
        return jsonify({"error": "Telemetry JSON file not found on disk"}), 404

    domain_slug = job["domain"].replace(".", "_")
    return send_file(
        str(p),
        as_attachment=True,
        download_name=f"DPDP_Forensic_Telemetry_{domain_slug}.json",
        mimetype="application/json"
    )


@app.route("/health")
def health_check():
    """Endpoint for desktop app launcher to verify backend readiness."""
    return jsonify({"status": "ok", "app": "dpdp_compliance_desktop"})


@app.route("/open-reports-folder", methods=["POST"])
def open_reports_folder():
    """Opens the user's compliance reports folder in the native file manager."""
    try:
        reports_dir = get_reports_dir()
        open_folder_in_file_manager(reports_dir)
        return jsonify({"status": "ok", "path": str(reports_dir)})
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500


# ---------------------------------------------------------------
# RUN
# ---------------------------------------------------------------
if __name__ == "__main__":
    # Create static folder if it doesn't exist
    Path("static").mkdir(exist_ok=True)
    app.run(debug=True, host="0.0.0.0", port=5000, threaded=True)