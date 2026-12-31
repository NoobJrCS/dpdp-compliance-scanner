# history_db.py
# ---------------------------------------------------------------------------
# DPDP Compliance Scanner — Persistent Local SQLite History & Remediation Diffing
#
# Stores completed scans in ~/.dpdp_cache/scan_history.db so audit history,
# JSON reports, generated PDF paths, and forensic evidence survive app restarts.
# Computes "Before vs. After" remediation deltas when re-auditing domains.
# ---------------------------------------------------------------------------

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

CACHE_DIR = Path.home() / ".dpdp_cache"
DB_PATH = CACHE_DIR / "scan_history.db"
_DB_LOCK = threading.Lock()


def _get_conn() -> sqlite3.Connection:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initializes the SQLite scans table and indexes if they do not exist."""
    with _DB_LOCK:
        conn = _get_conn()
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    target_url TEXT,
                    status TEXT NOT NULL,
                    risk_score INTEGER,
                    risk_grade TEXT,
                    risk_level TEXT,
                    grade_color TEXT,
                    passed_count INTEGER,
                    failed_count INTEGER,
                    critical_count INTEGER,
                    pre_consent_trackers INTEGER DEFAULT 0,
                    cmp_verdict TEXT,
                    pdf_path TEXT,
                    pitch_pdf_path TEXT,
                    evidence_json_path TEXT,
                    report_json TEXT,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans (domain)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC)")
            conn.commit()
        finally:
            conn.close()


def _normalize_domain_key(domain_or_url: str) -> str:
    d = (domain_or_url or "").strip().lower()
    d = d.replace("https://", "").replace("http://", "").split("/")[0]
    if d.startswith("www."):
        d = d[4:]
    return d


def compute_remediation_diff(
    domain: str,
    current_report: dict,
    current_job_id: Optional[str] = None
) -> Optional[dict]:
    """
    Compares current_report against the immediately preceding completed scan
    for the same normalized domain in SQLite. Returns None if no prior scan exists.
    """
    norm_domain = _normalize_domain_key(domain or current_report.get("target_url", ""))
    if not norm_domain:
        return None

    with _DB_LOCK:
        conn = _get_conn()
        try:
            if current_job_id:
                rows = conn.execute(
                    """
                    SELECT id, created_at, risk_score, risk_grade, report_json
                    FROM scans
                    WHERE domain = ? AND status = 'done' AND id != ?
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (norm_domain, current_job_id)
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, created_at, risk_score, risk_grade, report_json
                    FROM scans
                    WHERE domain = ? AND status = 'done'
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (norm_domain,)
                ).fetchall()
        finally:
            conn.close()

    if not rows:
        return None

    prev_row = rows[0]
    try:
        prev_report = json.loads(prev_row["report_json"]) if prev_row["report_json"] else {}
    except Exception:
        prev_report = {}

    prev_score = int(prev_row["risk_score"] if prev_row["risk_score"] is not None else prev_report.get("risk_score", 0))
    curr_score = int(current_report.get("risk_score", 0))
    score_delta = curr_score - prev_score

    prev_grade = prev_row["risk_grade"] or prev_report.get("risk_grade", "?")
    curr_grade = current_report.get("risk_grade", "?")
    grade_transition = f"{prev_grade} → {curr_grade}" if prev_grade != curr_grade else f"Unchanged ({curr_grade})"

    prev_checks = prev_report.get("checks", {})
    curr_checks = current_report.get("checks", {})

    fixed_checks = []
    regressed_checks = []
    for rule_id, curr_val in curr_checks.items():
        if not isinstance(curr_val, dict):
            continue
        prev_val = prev_checks.get(rule_id)
        if not isinstance(prev_val, dict):
            continue
        was_passed = bool(prev_val.get("passed"))
        is_passed = bool(curr_val.get("passed"))
        if not was_passed and is_passed:
            fixed_checks.append({
                "rule_id": rule_id,
                "label": curr_val.get("label", rule_id),
                "severity": curr_val.get("severity", "Medium")
            })
        elif was_passed and not is_passed:
            regressed_checks.append({
                "rule_id": rule_id,
                "label": curr_val.get("label", rule_id),
                "severity": curr_val.get("severity", "Medium")
            })

    prev_pa = prev_report.get("passive_audit") or {}
    curr_pa = current_report.get("passive_audit") or {}

    prev_tracker_names = {t.get("name") for t in prev_pa.get("tracker_requests", []) if t.get("name")}
    curr_tracker_names = {t.get("name") for t in curr_pa.get("tracker_requests", []) if t.get("name")}

    trackers_removed = sorted(prev_tracker_names - curr_tracker_names)
    trackers_added = sorted(curr_tracker_names - prev_tracker_names)

    return {
        "has_previous": True,
        "previous_job_id": prev_row["id"],
        "previous_date": (prev_row["created_at"] or "")[:16].replace("T", " "),
        "previous_score": prev_score,
        "previous_grade": prev_grade,
        "score_delta": score_delta,
        "grade_transition": grade_transition,
        "fixed_checks": fixed_checks,
        "regressed_checks": regressed_checks,
        "trackers_before": len(prev_tracker_names),
        "trackers_after": len(curr_tracker_names),
        "trackers_removed": trackers_removed,
        "trackers_added": trackers_added,
    }


def save_scan(
    job_id: str,
    domain: str,
    report: dict,
    pdf_path: Optional[str] = None,
    pitch_pdf_path: Optional[str] = None,
    evidence_json_path: Optional[str] = None,
    status: str = "done",
    created_at: Optional[str] = None
) -> None:
    """Persists a completed scan record and its full JSON report in SQLite."""
    init_db()
    norm_domain = _normalize_domain_key(domain or report.get("target_url", ""))
    pa = report.get("passive_audit") or {}
    cmp_data = pa.get("post_consent_audit") or {}
    summary = report.get("summary") or {}

    if not evidence_json_path:
        evidence_json_path = pa.get("evidence_json_path")

    # Strip large base64 images before serializing report_json if desired, or keep intact if moderate.
    # Screenshots are ~100-250KB; keeping them allows full forensic preview even after restart!
    serialized = json.dumps(report, ensure_ascii=False)

    ts = created_at or datetime.now().isoformat()

    with _DB_LOCK:
        conn = _get_conn()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    id, domain, target_url, status, risk_score, risk_grade,
                    risk_level, grade_color, passed_count, failed_count,
                    critical_count, pre_consent_trackers, cmp_verdict,
                    pdf_path, pitch_pdf_path, evidence_json_path,
                    report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    norm_domain,
                    report.get("target_url", ""),
                    status,
                    report.get("risk_score"),
                    report.get("risk_grade"),
                    report.get("risk_level"),
                    report.get("grade_color"),
                    summary.get("passed", 0),
                    summary.get("failed", 0),
                    summary.get("critical_failures", 0),
                    len(pa.get("tracker_requests", [])),
                    cmp_data.get("verdict", "No CMP Banner"),
                    str(pdf_path) if pdf_path else None,
                    str(pitch_pdf_path) if pitch_pdf_path else None,
                    str(evidence_json_path) if evidence_json_path else None,
                    serialized,
                    ts,
                )
            )
            conn.commit()
        finally:
            conn.close()


def get_recent_scans(limit: int = 25) -> List[Dict[str, Any]]:
    """Returns recent completed scans ordered newest-first, with domain scan counts."""
    init_db()
    with _DB_LOCK:
        conn = _get_conn()
        try:
            rows = conn.execute(
                """
                SELECT s.id, s.domain, s.target_url, s.status, s.risk_score,
                       s.risk_grade, s.risk_level, s.grade_color,
                       s.passed_count, s.failed_count, s.critical_count,
                       s.pre_consent_trackers, s.cmp_verdict,
                       s.pdf_path, s.pitch_pdf_path, s.evidence_json_path,
                       s.created_at,
                       (SELECT COUNT(*) FROM scans s2 WHERE s2.domain = s.domain AND s2.status = 'done') AS domain_scan_count
                FROM scans s
                WHERE s.status = 'done'
                ORDER BY s.created_at DESC
                LIMIT ?
                """,
                (limit,)
            ).fetchall()
        finally:
            conn.close()

    results = []
    for r in rows:
        pdf_p = r["pdf_path"]
        pitch_p = r["pitch_pdf_path"]
        ev_p = r["evidence_json_path"]
        results.append({
            "id": r["id"],
            "domain": r["domain"],
            "target_url": r["target_url"],
            "status": r["status"],
            "score": r["risk_score"],
            "grade": r["risk_grade"],
            "risk_level": r["risk_level"],
            "color": r["grade_color"] or "#64748b",
            "passed_count": r["passed_count"],
            "failed_count": r["failed_count"],
            "critical_count": r["critical_count"],
            "pre_consent_trackers": r["pre_consent_trackers"],
            "cmp_verdict": r["cmp_verdict"],
            "pdf_exists": bool(pdf_p and Path(pdf_p).exists()),
            "pitch_exists": bool(pitch_p and Path(pitch_p).exists()),
            "evidence_exists": bool(ev_p and Path(ev_p).exists()),
            "has_prior_scans": (r["domain_scan_count"] or 0) > 1,
            "created_at": r["created_at"],
        })
    return results


def get_scan(job_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a full persisted job dict (compatible with app.py job format)."""
    init_db()
    with _DB_LOCK:
        conn = _get_conn()
        try:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (job_id,)).fetchone()
        finally:
            conn.close()

    if not row:
        return None

    report = None
    if row["report_json"]:
        try:
            report = json.loads(row["report_json"])
        except Exception:
            report = None

    return {
        "id": row["id"],
        "domain": row["domain"],
        "status": row["status"],
        "created_at": row["created_at"],
        "pdf_path": row["pdf_path"],
        "pitch_pdf_path": row["pitch_pdf_path"],
        "evidence_json_path": row["evidence_json_path"],
        "report": report,
        "error": None,
    }


def delete_scan(job_id: str) -> bool:
    """Deletes a scan entry by job_id from SQLite."""
    init_db()
    with _DB_LOCK:
        conn = _get_conn()
        try:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (job_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()
