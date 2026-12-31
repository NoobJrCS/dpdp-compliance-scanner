# reporter.py
# ---------------------------------------------------------------------------
# DPDP Compliance Scanner — PDF Report Generator (Desktop Edition)
#
# Generates standardized corporate compliance reports using Jinja2 templates
# and Playwright's headless Chromium/Edge printing engine. Completely free
# of WeasyPrint / GTK / Pango dependencies.
# ---------------------------------------------------------------------------

import platform
from pathlib import Path
from jinja2 import Environment, FileSystemLoader

from utils_paths import get_resource_path, get_reports_dir
from branding_manager import get_branding
from rules import DPDP_RULES

TEMPLATES_DIR = get_resource_path("templates")
REPORTS_DIR   = get_reports_dir()
CSS_FILE      = TEMPLATES_DIR / "styles.css"
HTML_TEMPLATE = "report.html"


def sanitize_report(report: dict) -> dict:
    """
    Ensures all keys the Jinja2 template expects are present with safe defaults.
    Prevents UndefinedError crashes if the scan was partial or failed.
    """
    defaults = {
        "target_url":            "Unknown",
        "scan_date":             "Unknown",
        "scan_duration_seconds": 0,
        "risk_score":            0,
        "risk_grade":            "F",
        "risk_level":            "Unaudited",
        "grade_color":           "#ef4444",
        "audit_confidence":      "low",
        "score_breakdown": {
            "deductions":     [],
            "total_deducted": 0
        },
        "checks": {},
        "summary": {
            "total_checks":      0,
            "passed":            0,
            "failed":            0,
            "critical_failures": 0,
            "high_failures":     0,
            "medium_failures":   0
        },
        "critical_violations": [],
        "recommendations":     [],
        "pages_crawled":       [],
        "crawl_errors":        [],
        "passive_audit":       None,
        "retention_audit":     {},
        "children_audit":      {},
        "dsar_audit":          {},
        "remediation_diff":    None,
        "branding":            None
    }

    for key, value in defaults.items():
        report.setdefault(key, value)

    summary_defaults = {
        "total_checks":      0,
        "passed":            0,
        "failed":            0,
        "critical_failures": 0,
        "high_failures":     0,
        "medium_failures":   0
    }
    for key, value in summary_defaults.items():
        report["summary"].setdefault(key, value)

    report.setdefault("checks", {})
    for rule in DPDP_RULES:
        rid = rule["id"]
        if rid not in report["checks"]:
            report["checks"][rid] = {
                "label": rule["label"],
                "passed": False,
                "severity": rule["severity"],
                "points_deducted": 0,
                "recommendation": rule.get("recommendation", "")
            }

    for check_val in report.get("checks", {}).values():
        if isinstance(check_val, dict):
            check_val.setdefault("points_deducted", 0)

    for p in report.get("pages_crawled", []):
        if isinstance(p, dict):
            p.setdefault("char_count", 0)

    if not report.get("branding"):
        report["branding"] = get_branding()

    return report


def _launch_playwright_browser(playwright_instance):
    """
    Smart browser launcher:
    1. On Windows, tries system Microsoft Edge (channel="msedge") — preinstalled on 100% of Win10/11
    2. Tries system Google Chrome (channel="chrome")
    3. Falls back to standard bundled/downloaded Chromium
    """
    system = platform.system()
    if system == "Windows":
        try:
            return playwright_instance.chromium.launch(channel="msedge", headless=True)
        except Exception:
            pass

    try:
        return playwright_instance.chromium.launch(channel="chrome", headless=True)
    except Exception:
        pass

    return playwright_instance.chromium.launch(headless=True)


def _generate_pdf_with_playwright(rendered_html: str, output_path: Path):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = _launch_playwright_browser(p)
        page = browser.new_page()
        page.set_content(rendered_html, wait_until="load")
        if CSS_FILE.exists():
            page.add_style_tag(path=str(CSS_FILE))
        page.pdf(
            path=str(output_path),
            format="A4",
            print_background=True,
            prefer_css_page_size=True,
            margin={"top": "0mm", "bottom": "0mm", "left": "0mm", "right": "0mm"}
        )
        browser.close()


def generate_pdf_report(report: dict) -> str:
    """
    Renders Jinja2 HTML template and exports a clean corporate PDF report.
    Returns the absolute path to the generated PDF.
    """
    report = sanitize_report(report)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True
    )

    template = env.get_template(HTML_TEMPLATE)
    rendered_html = template.render(
        report=report,
        css_path=str(CSS_FILE)
    )

    domain_slug = (
        report.get("target_url", "unknown")
        .replace("https://", "")
        .replace("http://", "")
        .replace("/", "")
        .replace(".", "_")
        .strip("_")
    )
    output_filename = f"compliance_report_{domain_slug}.pdf"
    output_path     = REPORTS_DIR / output_filename

    print(f"  Generating PDF report...")
    print(f"  Template : {HTML_TEMPLATE}")
    print(f"  Output   : {output_path}")

    _generate_pdf_with_playwright(rendered_html, output_path)
    print(f"  [OK] PDF report generated successfully: {output_path}")
    return str(output_path)


def generate_executive_pitch_pdf(report: dict) -> str:
    """
    Renders Jinja2 HTML executive pitch template and exports a strictly 1-page PDF.
    Returns the absolute path to the generated PDF.
    """
    report = sanitize_report(report)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True
    )

    template = env.get_template("executive_pitch.html")
    rendered_html = template.render(
        report=report,
        css_path=str(CSS_FILE)
    )

    domain_slug = (
        report.get("target_url", "unknown")
        .replace("https://", "")
        .replace("http://", "")
        .replace("/", "")
        .replace(".", "_")
        .strip("_")
    )
    output_filename = f"executive_pitch_{domain_slug}.pdf"
    output_path     = REPORTS_DIR / output_filename

    print(f"  Generating 1-Page Executive Pitch PDF...")
    print(f"  Template : executive_pitch.html")
    print(f"  Output   : {output_path}")

    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = _launch_playwright_browser(p)
        page = browser.new_page()
        page.set_content(rendered_html, wait_until="load")
        page.pdf(
            path=str(output_path),
            format="A4",
            print_background=True,
            prefer_css_page_size=True,
            page_ranges="1",
            margin={"top": "0mm", "bottom": "0mm", "left": "0mm", "right": "0mm"}
        )
        browser.close()

    print(f"  [OK] Executive Pitch PDF generated successfully: {output_path}")
    return str(output_path)
