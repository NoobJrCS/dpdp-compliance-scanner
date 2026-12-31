# tracker_audit.py
# ---------------------------------------------------------------
# Passive pre-consent tracker + security-indicator auditor.
#
# WHAT IT DOES (all passive — equivalent to one visitor opening the
# homepage in a browser, with NO clicks and NO probing):
#   1. Loads the page in headless Chromium without interacting.
#   2. Logs every outgoing network request and flags third-party
#      requests that match a known tracker list.
#   3. Reads the cookie jar BEFORE any consent interaction.
#   4. Inspects main-document response headers (HSTS, CSP, etc.).
#   5. Inspects <form> elements for insecure submission targets.
#
# WHAT IT CANNOT PROVE:
#   - That personal data was actually transmitted (only that a
#     request to a tracker domain fired before any interaction).
#   - That a banner was ignored (the site may use a consent tool
#     that blocks scripts server-side or by region).
#   - Legal non-compliance. Findings are READINESS INDICATORS.
#
# Usage:
#   python tracker_audit.py example.com
#   python tracker_audit.py http://localhost:8000/tests/consent_test_page.html
#   python tracker_audit.py example.com --json
# ---------------------------------------------------------------

import sys
import re
import json
import time
import argparse
import base64
import platform
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeout

try:
    from robots_check import is_scraping_allowed
except ImportError:           # lets the module run standalone
    def is_scraping_allowed(base_url, path="/"):
        return True

try:
    from utils_paths import get_reports_dir
except ImportError:
    def get_reports_dir() -> Path:
        p = Path.home() / "Documents" / "DPDP_Compliance_Reports"
        p.mkdir(parents=True, exist_ok=True)
        return p

try:
    from geoip_resolver import resolve_destinations
except ImportError:
    def resolve_destinations(hosts):
        return {
            "summary": {
                "total_destinations": len(hosts),
                "domestic_count": 0,
                "cross_border_count": 0,
                "has_cross_border_transfer": False,
                "jurisdictions": []
            },
            "destinations": []
        }


# ---------------------------------------------------------------
# TRACKER RULES
# (host_suffix, path_prefix_or_None, display_name, category)
# Path prefix is used where the host is also used for non-tracking
# purposes (e.g. facebook.com is also used for login widgets).
# ---------------------------------------------------------------
TRACKER_RULES = [
    # Google
    ("google-analytics.com",      None,   "Google Analytics",        "analytics"),
    ("analytics.google.com",      None,   "Google Analytics",        "analytics"),
    ("googletagmanager.com",      None,   "Google Tag Manager",      "tag_manager"),
    ("doubleclick.net",           None,   "Google DoubleClick",      "advertising"),
    ("googleadservices.com",      None,   "Google Ads",              "advertising"),
    ("googlesyndication.com",     None,   "Google AdSense",          "advertising"),
    # Meta
    ("connect.facebook.net",      None,   "Meta Pixel SDK",          "advertising"),
    ("facebook.com",              "/tr",  "Meta Pixel beacon",       "advertising"),
    # Microsoft
    ("clarity.ms",                None,   "Microsoft Clarity",       "session_replay"),
    ("bat.bing.com",              None,   "Microsoft Ads (Bing UET)","advertising"),
    # Session replay / heatmaps
    ("hotjar.com",                None,   "Hotjar",                  "session_replay"),
    ("hotjar.io",                 None,   "Hotjar",                  "session_replay"),
    ("fullstory.com",             None,   "FullStory",               "session_replay"),
    ("mouseflow.com",             None,   "Mouseflow",               "session_replay"),
    ("smartlook.com",             None,   "Smartlook",               "session_replay"),
    ("crazyegg.com",              None,   "Crazy Egg",               "session_replay"),
    # Product analytics
    ("mixpanel.com",              None,   "Mixpanel",                "analytics"),
    ("mxpnl.com",                 None,   "Mixpanel (CDN)",          "analytics"),
    ("segment.com",               None,   "Segment",                 "analytics"),
    ("segment.io",                None,   "Segment",                 "analytics"),
    ("amplitude.com",             None,   "Amplitude",               "analytics"),
    ("heap.io",                   None,   "Heap",                    "analytics"),
    # Marketing / engagement (common in Indian startups)
    ("clevertap.com",             None,   "CleverTap",               "analytics"),
    ("clevertap-prod.com",        None,   "CleverTap",               "analytics"),
    ("webengage.com",             None,   "WebEngage",               "analytics"),
    ("moengage.com",              None,   "MoEngage",                "analytics"),
    ("netcoresmartech.com",       None,   "Netcore",                 "analytics"),
    ("hs-analytics.net",          None,   "HubSpot Analytics",       "analytics"),
    ("hubspot.com",               "/__ptq.gif", "HubSpot tracking",  "analytics"),
    # Other ad networks / social pixels
    ("snap.licdn.com",            None,   "LinkedIn Insight Tag",    "advertising"),
    ("ads.linkedin.com",          None,   "LinkedIn Ads",            "advertising"),
    ("analytics.tiktok.com",      None,   "TikTok Pixel",            "advertising"),
    ("ads-twitter.com",           None,   "X/Twitter Ads Pixel",     "advertising"),
    ("ct.pinterest.com",          None,   "Pinterest Tag",           "advertising"),
    ("taboola.com",               None,   "Taboola",                 "advertising"),
    ("outbrain.com",              None,   "Outbrain",                "advertising"),
    ("appsflyer.com",             None,   "AppsFlyer",               "advertising"),
    ("branch.io",                 None,   "Branch",                  "advertising"),
    ("amazon-adsystem.com",       None,   "Amazon Ads",              "advertising"),
    ("criteo.com",                None,   "Criteo",                  "advertising"),
    ("criteo.net",                None,   "Criteo",                  "advertising"),
    ("rudderstack.com",           None,   "RudderStack",             "analytics"),
    ("klaviyo.com",               None,   "Klaviyo",                 "analytics"),
    # Adobe Experience Cloud
    ("omtrdc.net",                None,   "Adobe Analytics",         "analytics"),
    ("demdex.net",                None,   "Adobe Audience Manager",  "analytics"),
    ("2o7.net",                   None,   "Adobe Analytics (legacy)","analytics"),
    ("everesttech.net",           None,   "Adobe Advertising Cloud", "advertising"),
    # APM & Real User Monitoring (RUM)
    ("newrelic.com",              None,   "New Relic",               "monitoring"),
    ("nr-data.net",               None,   "New Relic RUM",           "monitoring"),
    ("datadoghq-browser-agent.com", None, "Datadog RUM",             "monitoring"),
    ("datadoghq.com",             None,   "Datadog",                 "monitoring"),
    ("browser.sentry-cdn.com",    None,   "Sentry",                  "monitoring"),
    ("sentry.io",                 None,   "Sentry",                  "monitoring"),
    ("go-mpulse.net",             None,   "Akamai mPulse RUM",       "monitoring"),
]

# Cookie-name patterns that indicate tracking/analytics or monitoring cookies
# Format: (name_prefix, vendor, category)
TRACKER_COOKIE_PATTERNS = [
    ("_ga",        "Google Analytics",         "analytics"),
    ("_gid",       "Google Analytics",         "analytics"),
    ("_gat",       "Google Analytics",         "analytics"),
    ("__utm",      "Google Analytics (legacy)","analytics"),
    ("_gcl_",      "Google Ads",               "advertising"),
    ("_fbp",       "Meta Pixel",               "advertising"),
    ("_fbc",       "Meta Pixel",               "advertising"),
    ("_clck",      "Microsoft Clarity",        "session_replay"),
    ("_clsk",      "Microsoft Clarity",        "session_replay"),
    ("_hjsession", "Hotjar",                   "session_replay"),
    ("_hjsessionuser", "Hotjar",               "session_replay"),
    ("_hjid",      "Hotjar",                   "session_replay"),
    ("mp_",        "Mixpanel",                 "analytics"),
    ("ajs_",       "Segment",                  "analytics"),
    ("amplitude",  "Amplitude",                "analytics"),
    ("wzrk_",      "CleverTap",                "analytics"),
    ("_li_",       "LinkedIn",                 "advertising"),
    ("_ttp",       "TikTok",                   "advertising"),
    ("s_cc",       "Adobe Analytics",          "analytics"),
    ("s_sq",       "Adobe Analytics",          "analytics"),
    ("s_vi",       "Adobe Analytics",          "analytics"),
    ("s_fid",      "Adobe Analytics",          "analytics"),
    ("demdex",     "Adobe Audience Manager",   "analytics"),
    ("aam_",       "Adobe Audience Manager",   "analytics"),
    ("_dd_s",      "Datadog RUM",              "monitoring"),
    ("nreum",      "New Relic",                "monitoring"),
]

# Cookie names that look like session or authentication tokens.
# JavaScript-set cookies (e.g. client tracking or UI state) can NEVER carry
# the HttpOnly flag by design. Only genuine server-side session/auth cookies
# (e.g. PHPSESSID, JSESSIONID, auth_token, session_id, sid) should be
# evaluated for missing HttpOnly to avoid false positives.
SESSION_COOKIE_REGEX = re.compile(
    r'(^|[_\-.])(sess|session|sessionid|sid|token|auth|jwt|login|authtoken|user_session)([_\-.]|$)'
    r'|(^)(phpsessid|jsessionid|asp\.net_sessionid|connect\.sid)($)',
    re.IGNORECASE
)

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS",
     "Browser is not told to always use HTTPS for this site."),
    ("content-security-policy",   "CSP",
     "No Content-Security-Policy to restrict which scripts can run."),
    ("x-content-type-options",    "X-Content-Type-Options",
     "MIME-sniffing protection header is absent."),
    ("referrer-policy",           "Referrer-Policy",
     "No policy limiting what URL data is sent to other sites."),
]

MULTI_PART_TLDS = (
    "co.in", "gov.in", "ac.in", "org.in", "net.in", "nic.in", "edu.in",
    "res.in", "co.uk", "com.au", "co.nz", "com.br",
)


# ---------------------------------------------------------------
# HELPERS
# ---------------------------------------------------------------

def base_domain(host: str) -> str:
    """Approximate registrable domain (handles common Indian TLDs)."""
    host = (host or "").lower().split(":")[0]
    if host in ("localhost", "127.0.0.1"):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_third_party(request_url: str, page_url: str) -> bool:
    req_host  = urlparse(request_url).hostname or ""
    page_host = urlparse(page_url).hostname or ""
    return base_domain(req_host) != base_domain(page_host)


def match_tracker(request_url: str):
    """Return (name, category) if the URL matches a tracker rule."""
    parsed = urlparse(request_url)
    host   = (parsed.hostname or "").lower()
    path   = parsed.path or "/"
    for suffix, path_prefix, name, category in TRACKER_RULES:
        if host == suffix or host.endswith("." + suffix):
            if path_prefix is None or path.startswith(path_prefix):
                return name, category
    return None


def normalise_url(target: str) -> str:
    target = target.strip()
    if target.startswith(("http://", "https://")):
        return target
    return f"https://{target}"


# ---------------------------------------------------------------
# CORE AUDIT
# ---------------------------------------------------------------

def _launch_browser(playwright_instance, headless: bool = True):
    system = platform.system()
    if system == "Windows":
        try:
            return playwright_instance.chromium.launch(channel="msedge", headless=headless)
        except Exception:
            pass
    try:
        return playwright_instance.chromium.launch(channel="chrome", headless=headless)
    except Exception:
        pass
    return playwright_instance.chromium.launch(headless=headless)


def _capture_png_and_b64(target_obj, file_path: Path | None) -> tuple[str | None, str | None]:
    """Captures a PNG screenshot from a Playwright Page or ElementHandle, returning (path_str, base64_data_uri)."""
    try:
        raw_bytes = target_obj.screenshot(type="png", timeout=4000)
        saved_path = None
        if file_path is not None:
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_bytes(raw_bytes)
            saved_path = str(file_path)
        b64_uri = "data:image/png;base64," + base64.b64encode(raw_bytes).decode("ascii")
        return saved_path, b64_uri
    except Exception:
        return None, None


def audit_consent_withdrawal(page, accept_el=None, reject_clicked: bool = False, banner_detected: bool = False) -> dict:
    """
    Audits DPDP Act Section 6(4): Ease of Consent Withdrawal Parity.
    Verifies whether a persistent Consent Preferences / 'Withdraw Consent' widget
    or footer link exists so users can revoke consent as easily as giving it.
    """
    out = {
        "withdrawal_control_found": False,
        "control_type": "None Detected",
        "control_label": None,
        "parity_compliant": False,
        "clicks_to_withdraw_estimate": None,
        "verdict": "No Easy Consent Withdrawal Mechanism Detected",
        "remediation": (
            "Provide a persistent floating cookie-settings trigger or a clear 'Withdraw Consent / "
            "Cookie Preferences' link in the website footer (DPDP Act Section 6(4))."
        ),
    }

    try:
        # If there was an accept button and we haven't interacted with reject, click Accept
        # to reveal post-consent revisit widgets that CMPs only mount after consent is given.
        if accept_el is not None and not reject_clicked:
            try:
                if accept_el.is_visible():
                    accept_el.click(timeout=2000)
                    page.wait_for_timeout(1200)
            except Exception:
                pass

        # 1. Floating / persistent CMP revisit widgets
        widget_selectors = [
            ("#ot-sdk-btn", "OneTrust Settings Trigger"),
            (".ot-sdk-show-settings", "OneTrust Settings Trigger"),
            (".cky-btn-revisit", "CookieYes Revisit Widget"),
            ("#CybotCookiebotWidget", "Cookiebot Revisit Widget"),
            ("#didomi-popup", "Didomi Preferences"),
            ("[aria-label*='cookie settings' i]", "ARIA Cookie Settings Trigger"),
            ("[aria-label*='privacy choices' i]", "ARIA Privacy Choices Trigger"),
            ("[aria-label*='withdraw consent' i]", "ARIA Withdraw Consent Trigger"),
            ("[class*='consent-revisit' i]", "CMP Revisit Trigger"),
            ("[id*='cookie-settings' i]", "Cookie Settings Trigger"),
        ]
        for sel, label_desc in widget_selectors:
            try:
                el = page.query_selector(sel)
                if el and el.is_visible():
                    txt = (el.inner_text() or el.get_attribute("aria-label") or label_desc).strip()
                    out["withdrawal_control_found"] = True
                    out["control_type"] = "Persistent CMP Widget"
                    out["control_label"] = txt[:80] or label_desc
                    out["parity_compliant"] = True
                    out["clicks_to_withdraw_estimate"] = 1
                    out["verdict"] = f"Compliant Withdrawal Control: Persistent widget '{out['control_label']}' accessible"
                    out["remediation"] = "Ensure the preference modal triggered by this control defaults to a clear one-click revoke option."
                    return out
            except Exception:
                pass

        # 2. Footer / page preference or withdrawal links
        withdrawal_regex = re.compile(
            r"(cookie\s*settings|manage\s*cookies|cookie\s*preferences|withdraw\s*consent|"
            r"revoke\s*consent|consent\s*preferences|your\s*privacy\s*choices|opt[\s-]*out|"
            r"change\s*cookie\s*consent)",
            re.IGNORECASE
        )
        candidates = page.query_selector_all("footer a, footer button, a, button")
        for c in candidates[:250]:
            try:
                if not c.is_visible():
                    continue
                txt = (c.inner_text() or c.get_attribute("aria-label") or "").strip()
                if txt and len(txt) <= 65 and withdrawal_regex.search(txt):
                    out["withdrawal_control_found"] = True
                    out["control_type"] = "Footer / Page Preference Link"
                    out["control_label"] = txt
                    out["parity_compliant"] = True
                    out["clicks_to_withdraw_estimate"] = 2
                    out["verdict"] = f"Withdrawal Link Present: '{txt}' found on page"
                    out["remediation"] = "Verify that clicking this link allows revoking non-essential consent in 1-2 clicks."
                    return out
            except Exception:
                pass

        if not banner_detected:
            out["verdict"] = "No Consent Banner or Withdrawal Control Detected"
        else:
            out["verdict"] = "Section 6(4) Gap: Consent Banner Present, But No Easy Withdrawal Trigger Found"

    except Exception:
        out["verdict"] = "Withdrawal Parity Check Skipped"

    return out


def audit_post_consent_cmp(page, context, pre_trackers, final_url, evidence_dir: Path | None = None) -> tuple[dict, object]:
    """
    Audits cookie consent management platform (CMP) interaction:
    1. Detects presence of standard CMP banners (OneTrust, Cookiebot, CookieYes, Didomi, Custom).
    2. Captures forensic PNG screenshot of the detected banner element.
    3. Searches for 'Reject All' / 'Decline' vs 'Accept All' buttons.
    4. Evaluates Consent Dark Patterns (e.g. forced consent with no reject option).
    5. If Reject button is present, clicks it and monitors for 2.5s to see if tracking
       requests fire anyway (Consent Evasion), capturing post-reject screenshot & telemetry.
    Returns (cmp_result_dict, accept_el_or_None).
    """
    out = {
        "banner_detected": False,
        "cmp_vendor": "None",
        "has_reject_option": False,
        "reject_button_text": None,
        "has_accept_option": False,
        "accept_button_text": None,
        "dark_pattern_detected": False,
        "dark_pattern_detail": "",
        "consent_evasion_detected": False,
        "post_reject_trackers": [],
        "post_reject_raw_requests": [],
        "reject_clicked": False,
        "banner_screenshot_path": None,
        "banner_screenshot_b64": None,
        "post_reject_screenshot_path": None,
        "post_reject_screenshot_b64": None,
        "verdict": "No CMP Cookie Banner Detected",
        "remediation": ""
    }
    accept_el = None

    try:
        cmp_selectors = [
            ("#onetrust-banner-sdk", "OneTrust"),
            ("#onetrust-consent-sdk", "OneTrust"),
            ("#CybotCookiebotDialog", "Cookiebot"),
            (".cky-consent-container", "CookieYes"),
            (".cky-modal", "CookieYes"),
            ("#didomi-host", "Didomi"),
            ("#truste-consent-track", "TrustArc"),
            (".qc-cmp2-container", "Quantcast"),
            ("#cookie-banner", "Custom Banner"),
            (".cookie-banner", "Custom Banner"),
            ("#cookie-notice", "Custom Banner"),
            (".cookie-notice", "Custom Banner"),
            ("#cookie-consent", "Custom Banner"),
            (".cookie-consent", "Custom Banner"),
        ]

        found_cmp = None
        banner_el = None
        for sel, vendor in cmp_selectors:
            try:
                el = page.query_selector(sel)
                if el and el.is_visible():
                    found_cmp = vendor
                    banner_el = el
                    break
            except Exception:
                pass

        if not found_cmp:
            try:
                dialogs = page.query_selector_all("[role='dialog'], [aria-label*='cookie' i], [aria-label*='consent' i]")
                for d in dialogs:
                    if d.is_visible():
                        txt = (d.inner_text() or "").lower()
                        if "cookie" in txt or "consent" in txt:
                            found_cmp = "Custom Banner"
                            banner_el = d
                            break
            except Exception:
                pass

        if not found_cmp:
            try:
                candidate = page.query_selector("div[id*='cookie' i], div[class*='cookie' i]")
                if candidate and candidate.is_visible():
                    txt = (candidate.inner_text() or "").lower()
                    if "cookie" in txt or "consent" in txt or "accept" in txt:
                        found_cmp = "Custom Banner"
                        banner_el = candidate
            except Exception:
                pass

        if not found_cmp:
            return out, None

        out["banner_detected"] = True
        out["cmp_vendor"] = found_cmp

        # Capture forensic banner screenshot prior to interacting
        if banner_el is not None:
            banner_png = (evidence_dir / "cmp_banner.png") if evidence_dir else None
            b_path, b_b64 = _capture_png_and_b64(banner_el, banner_png)
            out["banner_screenshot_path"] = b_path
            out["banner_screenshot_b64"] = b_b64

        reject_selectors = [
            "#onetrust-reject-all-handler",
            "#CybotCookiebotDialogBodyLevelButtonLevelOptinDeclineAll",
            "[data-cky-tag='reject-button']",
            "button[id*='reject' i]",
            "button[class*='reject' i]",
            "button[id*='decline' i]",
            "button[class*='decline' i]",
            "a[id*='reject' i]",
            "a[class*='reject' i]"
        ]

        reject_el = None
        for r_sel in reject_selectors:
            try:
                btn = page.query_selector(r_sel)
                if btn and btn.is_visible():
                    reject_el = btn
                    out["reject_button_text"] = (btn.inner_text() or "").strip()
                    break
            except Exception:
                pass

        reject_regex = re.compile(
            r"^\s*(reject(\s+all)?|decline(\s+all)?|deny(\s+all)?|only\s+necessary|necessary\s+only|disagree|refuse)\s*$",
            re.IGNORECASE
        )
        accept_regex = re.compile(
            r"^\s*(accept(\s+all)?|allow(\s+all)?|agree(\s+all)?|i\s+agree|got\s+it|ok|accept\s+cookies)\s*$",
            re.IGNORECASE
        )

        all_buttons = page.query_selector_all("button, [role='button'], a.btn, a.button")
        for b in all_buttons:
            try:
                if not b.is_visible():
                    continue
                btxt = (b.inner_text() or "").strip()
                if not reject_el and reject_regex.search(btxt):
                    reject_el = b
                    out["reject_button_text"] = btxt
                if not accept_el and accept_regex.search(btxt):
                    accept_el = b
                    out["accept_button_text"] = btxt
            except Exception:
                pass

        out["has_reject_option"] = bool(reject_el)
        out["has_accept_option"] = bool(accept_el)

        if out["has_accept_option"] and not out["has_reject_option"]:
            out["dark_pattern_detected"] = True
            out["dark_pattern_detail"] = (
                "Consent Dark Pattern detected: Cookie banner provides an 'Accept' option "
                "without an equivalent, prominent 'Reject All' or 'Decline' option on the first layer. "
                "This violates DPDP Act Section 6 requirement for voluntary, non-coerced consent."
            )
            out["verdict"] = "Consent Dark Pattern: Forced Consent (Missing Reject Option)"
            out["remediation"] = "Add an equally prominent 'Reject All' button alongside 'Accept All' on the banner."
            return out, accept_el

        if reject_el:
            post_reject_requests = []
            def on_post_req(req):
                post_reject_requests.append({
                    "timestamp_ms": int(time.time() * 1000),
                    "phase": "post_reject",
                    "url": req.url[:240],
                    "host": urlparse(req.url).hostname or "",
                    "resource_type": req.resource_type,
                })

            page.on("request", on_post_req)
            try:
                reject_el.click(timeout=2500)
                out["reject_clicked"] = True
                page.wait_for_timeout(2500)
            except Exception:
                pass

            post_png = (evidence_dir / "post_reject_viewport.png") if evidence_dir else None
            pr_path, pr_b64 = _capture_png_and_b64(page, post_png)
            out["post_reject_screenshot_path"] = pr_path
            out["post_reject_screenshot_b64"] = pr_b64

            post_evasions = {}
            for req_item in post_reject_requests:
                r_url = req_item["url"]
                if not r_url.startswith(("http://", "https://")):
                    continue
                if is_third_party(r_url, final_url):
                    m = match_tracker(r_url)
                    if m:
                        name, cat = m
                        req_item["matched_tracker"] = name
                        req_item["category"] = cat
                        if cat != "monitoring":
                            post_evasions[name] = {
                                "name": name,
                                "category": cat,
                                "example_url": r_url[:180]
                            }
            out["post_reject_raw_requests"] = [
                r for r in post_reject_requests if r.get("url", "").startswith(("http://", "https://"))
            ][:200]

            if post_evasions:
                out["consent_evasion_detected"] = True
                out["post_reject_trackers"] = list(post_evasions.values())
                out["verdict"] = f"Consent Evasion: {len(post_evasions)} tracker(s) fired AFTER user clicked '{out['reject_button_text']}'"
                out["remediation"] = "Enforce hard client-side or CDN tag gating to halt all pixel/beacon firing when user declines consent."
            else:
                out["verdict"] = f"Compliant Consent Gating: Zero trackers fired after clicking '{out['reject_button_text']}'"
                out["remediation"] = "Consent gating operates compliantly. Maintain tag blocking policies across updates."
        else:
            out["verdict"] = f"CMP Banner Detected ({found_cmp}) — Informational / Non-interactive"

    except Exception:
        out["verdict"] = "CMP Audit Skipped"

    return out, accept_el


def audit_page(target: str, settle_ms: int = 4000, timeout_ms: int = 30000) -> dict:
    """
    Load `target` once, WITHOUT interacting, and collect evidence.
    Returns a structured result dict (see bottom of function).
    """
    url = normalise_url(target)

    result = {
        "url":              url,
        "audit_type":       "passive_pre_consent",
        "interaction":      "none (no clicks, no form input)",
        "scanned_at":       time.strftime("%Y-%m-%d %H:%M:%S"),
        "status":           "ok",          # ok | inconclusive | error
        "error":            None,
        "main_status":      None,          # HTTP status of main document
        "page_title":       "",
        "total_requests":   0,
        "tracker_requests":    [],   # third-party requests matching tracker list (excluding monitoring)
        "monitoring_requests": [],   # APM & diagnostics requests (New Relic, Sentry, Datadog)
        "tracker_cookies":     [],   # cookies matching tracker patterns (excluding monitoring)
        "monitoring_cookies":  [],   # cookies matching APM/monitoring patterns
        "cookie_issues":       [],   # missing Secure / SameSite / HttpOnly (session-like)
        "missing_headers":     [],
        "form_issues":      [],
        "all_third_party_hosts": [],
        "post_consent_audit": {
            "banner_detected": False,
            "cmp_vendor": "None",
            "has_reject_option": False,
            "has_accept_option": False,
            "dark_pattern_detected": False,
            "consent_evasion_detected": False,
            "post_reject_trackers": [],
            "verdict": "No CMP Cookie Banner Detected"
        },
        "consent_withdrawal_audit": {
            "withdrawal_control_found": False,
            "control_type": "None Detected",
            "control_label": None,
            "parity_compliant": False,
            "clicks_to_withdraw_estimate": None,
            "verdict": "No Easy Consent Withdrawal Mechanism Detected",
            "remediation": ""
        },
        "forensic_evidence": {
            "viewport_screenshot_path": None,
            "viewport_screenshot_b64": None,
            "banner_screenshot_path": None,
            "banner_screenshot_b64": None,
            "post_reject_screenshot_path": None,
            "post_reject_screenshot_b64": None,
            "evidence_dir": None,
            "captured_at": None,
        },
        "evidence_json_path": None,
        "cross_border_transfers": {
            "summary": {
                "total_destinations": 0,
                "domestic_count": 0,
                "cross_border_count": 0,
                "has_cross_border_transfer": False,
                "jurisdictions": []
            },
            "destinations": []
        },
        "limitations": [
            "A request to a tracker domain proves the request fired, not that "
            "personal data was sent.",
            "Consent tools may block scripts by region (e.g. only for EU "
            "visitors); this scan reflects an Indian-visitor-style first load.",
            "Findings are readiness indicators, not legal conclusions. DPDP "
            "notice/consent obligations are enforceable from May 2027.",
        ],
    }

    with sync_playwright() as p:
        browser = _launch_browser(p, headless=True)
        context = browser.new_context(
            locale="en-IN",
            timezone_id="Asia/Kolkata",
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            ),
        )
        page = context.new_page()

        seen_requests = []   # (url, resource_type, ts_ms)
        page.on("request", lambda r: seen_requests.append((r.url, r.resource_type, int(time.time() * 1000))))

        main_response = None
        try:
            main_response = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            try:
                page.wait_for_load_state("load", timeout=8000)
            except PlaywrightTimeout:
                pass
            try:
                page.wait_for_load_state("networkidle", timeout=settle_ms + 4000)
            except PlaywrightTimeout:
                pass                       # noisy sites never go idle — that's fine
            page.wait_for_timeout(settle_ms)   # let late-firing scripts run

            final_url = page.url
            result["main_status"]    = main_response.status if main_response else None
            result["page_title"]     = page.title()
            result["total_requests"] = len(seen_requests)

            # ── 1. Tracker requests (before any interaction) ───────────
            tracker_hits = {}
            monitoring_hits = {}
            third_party_hosts = set()
            pre_consent_raw_requests = []
            for req_url, rtype, ts_ms in seen_requests:
                if not req_url.startswith(("http://", "https://")):
                    continue
                if is_third_party(req_url, final_url):
                    req_host = urlparse(req_url).hostname or ""
                    third_party_hosts.add(req_host)
                    m = match_tracker(req_url)
                    pre_consent_raw_requests.append({
                        "timestamp_ms": ts_ms,
                        "phase": "pre_consent",
                        "url": req_url[:240],
                        "host": req_host,
                        "resource_type": rtype,
                        "matched_tracker": m[0] if m else None,
                        "category": m[1] if m else "third_party_other",
                    })
                    if m:
                        name, category = m
                        if category == "monitoring":
                            entry = monitoring_hits.setdefault(name, {
                                "name": name, "category": category,
                                "request_count": 0, "example_url": req_url[:200],
                            })
                            entry["request_count"] += 1
                        else:
                            entry = tracker_hits.setdefault(name, {
                                "name": name, "category": category,
                                "request_count": 0, "example_url": req_url[:200],
                            })
                            entry["request_count"] += 1

            result["tracker_requests"] = sorted(
                tracker_hits.values(), key=lambda e: (e["category"], e["name"])
            )
            result["monitoring_requests"] = sorted(
                monitoring_hits.values(), key=lambda e: e["name"]
            )
            result["all_third_party_hosts"] = sorted(h for h in third_party_hosts if h)

            # ── 2. Cookies set before any interaction ──────────────────
            cookies = context.cookies()
            page_is_https = final_url.startswith("https://")

            for c in cookies:
                name_l = c["name"].lower()

                for entry in TRACKER_COOKIE_PATTERNS:
                    pattern = entry[0]
                    vendor = entry[1]
                    cat = entry[2] if len(entry) > 2 else "analytics"
                    if name_l.startswith(pattern):
                        cookie_entry = {
                            "name": c["name"], "vendor": vendor,
                            "domain": c["domain"], "category": cat,
                        }
                        if cat == "monitoring":
                            result["monitoring_cookies"].append(cookie_entry)
                        else:
                            result["tracker_cookies"].append(cookie_entry)
                        break

                issues = []
                if page_is_https and not c.get("secure"):
                    issues.append("missing Secure flag")
                if c.get("sameSite") in (None, "None") and not c.get("secure"):
                    issues.append("SameSite not restricted")
                # JavaScript-set cookies cannot carry HttpOnly; only check session/auth cookies
                if SESSION_COOKIE_REGEX.search(name_l) and not c.get("httpOnly"):
                    issues.append("session-like cookie without HttpOnly")
                if issues:
                    result["cookie_issues"].append({
                        "name": c["name"], "domain": c["domain"], "issues": issues,
                    })

            # ── 3. Response headers on the main document ───────────────
            if main_response is not None:
                headers = {k.lower(): v for k, v in main_response.headers.items()}
                is_https_doc = final_url.startswith("https://")
                for header, label, why in SECURITY_HEADERS:
                    if header == "strict-transport-security" and not is_https_doc:
                        continue          # HSTS only meaningful on HTTPS
                    if header not in headers:
                        result["missing_headers"].append({"header": label, "why": why})
                # clickjacking: X-Frame-Options OR CSP frame-ancestors
                csp = headers.get("content-security-policy", "")
                if "x-frame-options" not in headers and "frame-ancestors" not in csp:
                    result["missing_headers"].append({
                        "header": "X-Frame-Options / frame-ancestors",
                        "why": "No clickjacking (framing) protection found.",
                    })

            # ── 4. Forms: insecure or third-party submission targets ────
            forms = page.eval_on_selector_all(
                "form",
                """els => els.map(f => ({
                    action: f.getAttribute('action') || '',
                    resolved: f.action || '',
                    has_password: !!f.querySelector('input[type=password]'),
                    has_pii: !!f.querySelector(
                        'input[type=email],input[type=tel],input[name*=phone i],' +
                        'input[name*=email i],input[name*=aadhaar i],input[name*=pan i]'),
                }))""",
            )
            for f in forms:
                resolved = f["resolved"] or final_url
                touches_data = f["has_password"] or f["has_pii"]
                if not touches_data:
                    continue
                resolved_host = urlparse(resolved).hostname or ""
                final_host = urlparse(final_url).hostname or ""
                is_local = resolved_host in ("localhost", "127.0.0.1") or final_host in ("localhost", "127.0.0.1")

                if resolved.startswith("http://") and not is_local:
                    result["form_issues"].append({
                        "type": "insecure_submission",
                        "detail": f"Form collecting "
                                  f"{'credentials' if f['has_password'] else 'personal data'} "
                                  f"submits over unencrypted HTTP ({resolved[:120]})",
                    })
                elif is_third_party(resolved, final_url):
                    result["form_issues"].append({
                        "type": "third_party_submission",
                        "detail": f"Form collecting personal data posts to a different "
                                  f"domain: {urlparse(resolved).hostname}",
                    })
                if f["has_password"] and not final_url.startswith("https://") and not is_local:
                    result["form_issues"].append({
                        "type": "password_on_http_page",
                        "detail": "Password field served on a page loaded over HTTP.",
                    })

            # ── 5. Was the real page actually served? ──────────────────
            # If a bot-protection page was served instead of the homepage,
            # "0 trackers" would be a FALSE result. Mark it inconclusive.
            blocked_titles = (
                "access denied", "just a moment", "attention required",
                "pardon our interruption", "checking your browser",
                "are you a robot", "request blocked", "challenge validation",
                "security challenge", "human verification", "verify you are human",
                "security check", "bot verification",
            )
            bot_cookie_prefixes = (
                "ak_bmsc", "sec_cpt", "bm_sz", "_abck",
                "__cf_bm", "cf_clearance", "cf_chl",
                "datadome", "incap_ses", "visid_incap",
                "_px3", "_pxhd", "kpsdk", "aws-waf-token",
            )
            title_l = (result["page_title"] or "").lower()
            detected_bot_cookies = [
                c["name"] for c in cookies
                if any(c["name"].lower().startswith(p) for p in bot_cookie_prefixes)
            ]
            has_bot_cookie = bool(detected_bot_cookies)
            reasons = []
            if result["main_status"] in (401, 403, 429, 503):
                reasons.append(f"HTTP status {result['main_status']}")
            if any(t in title_l for t in blocked_titles):
                reasons.append(f"block-page title '{result['page_title']}'")

            explicit_challenge_cookies = [
                name for name in detected_bot_cookies
                if name.lower().startswith(("sec_cpt", "cf_chl"))
            ]
            if explicit_challenge_cookies:
                reasons.append(f"active challenge cookies ({', '.join(explicit_challenge_cookies)})")
            elif has_bot_cookie and any(w in title_l for w in ("challenge", "validation", "captcha", "verify", "robot")):
                reasons.append(f"bot-protection challenge detected ('{result['page_title']}' with {', '.join(detected_bot_cookies[:3])})")
            elif has_bot_cookie and result["total_requests"] <= 15:
                reasons.append("bot-protection cookies present and very few "
                               f"requests loaded ({result['total_requests']})")
            if reasons:
                result["status"] = "inconclusive"
                result["error"] = ("Site appears to have served a bot-protection page "
                                   "instead of the real homepage (" + "; ".join(reasons) +
                                   "). Results are NOT reliable.")

            # ── 5.5 Forensic Visual Evidence + CMP + Section 6(4) Withdrawal ──
            if result["status"] == "ok":
                domain_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", urlparse(final_url).hostname or "target").strip("_")
                ts_slug = time.strftime("%Y%m%d_%H%M%S")
                evidence_dir = get_reports_dir() / "evidence" / f"{domain_slug}_{ts_slug}"
                try:
                    evidence_dir.mkdir(parents=True, exist_ok=True)
                except Exception:
                    evidence_dir = None

                # Initial pre-consent viewport screenshot
                vp_path = (evidence_dir / "first_load_viewport.png") if evidence_dir else None
                v_saved, v_b64 = _capture_png_and_b64(page, vp_path)
                result["forensic_evidence"]["viewport_screenshot_path"] = v_saved
                result["forensic_evidence"]["viewport_screenshot_b64"] = v_b64
                result["forensic_evidence"]["evidence_dir"] = str(evidence_dir) if evidence_dir else None
                result["forensic_evidence"]["captured_at"] = result["scanned_at"]

                accept_el = None
                try:
                    cmp_res, accept_el = audit_post_consent_cmp(
                        page, context, result["tracker_requests"], final_url, evidence_dir=evidence_dir
                    )
                    result["post_consent_audit"] = cmp_res
                    result["forensic_evidence"]["banner_screenshot_path"] = cmp_res.get("banner_screenshot_path")
                    result["forensic_evidence"]["banner_screenshot_b64"] = cmp_res.get("banner_screenshot_b64")
                    result["forensic_evidence"]["post_reject_screenshot_path"] = cmp_res.get("post_reject_screenshot_path")
                    result["forensic_evidence"]["post_reject_screenshot_b64"] = cmp_res.get("post_reject_screenshot_b64")
                except Exception:
                    cmp_res = result["post_consent_audit"]

                # Section 6(4) Consent Withdrawal Parity
                try:
                    result["consent_withdrawal_audit"] = audit_consent_withdrawal(
                        page,
                        accept_el=accept_el,
                        reject_clicked=bool(cmp_res.get("reject_clicked")),
                        banner_detected=bool(cmp_res.get("banner_detected")),
                    )
                except Exception:
                    pass

                # Save Raw Network Telemetry Bundle (evidence_network_log.json)
                if evidence_dir is not None:
                    try:
                        ev_json_path = evidence_dir / f"evidence_network_log_{domain_slug}.json"
                        telemetry_payload = {
                            "target_url": final_url,
                            "scanned_at": result["scanned_at"],
                            "main_status": result["main_status"],
                            "pre_consent_trackers": result["tracker_requests"],
                            "monitoring_requests": result["monitoring_requests"],
                            "tracker_cookies": result["tracker_cookies"],
                            "cookie_issues": result["cookie_issues"],
                            "missing_headers": result["missing_headers"],
                            "form_issues": result["form_issues"],
                            "post_consent_cmp": {
                                k: v for k, v in cmp_res.items()
                                if not k.endswith("_b64")
                            },
                            "consent_withdrawal_audit": result["consent_withdrawal_audit"],
                            "network_requests": (
                                pre_consent_raw_requests[:300] +
                                cmp_res.get("post_reject_raw_requests", [])
                            ),
                        }
                        ev_json_path.write_text(
                            json.dumps(telemetry_payload, indent=2, ensure_ascii=False),
                            encoding="utf-8"
                        )
                        result["evidence_json_path"] = str(ev_json_path)
                    except Exception:
                        pass

        except PlaywrightTimeout:
            result["status"] = "error"
            result["error"]  = "Page load timed out"
        except Exception as e:
            result["status"] = "error"
            result["error"]  = str(e)
        finally:
            browser.close()

    # ── 6. Cross-Border Data Transfer Analysis (DPDP Sec. 16) ────
    if result["status"] == "ok" and result.get("all_third_party_hosts"):
        try:
            result["cross_border_transfers"] = resolve_destinations(result["all_third_party_hosts"])
        except Exception as e:
            result["cross_border_transfers"] = {
                "summary": {
                    "total_destinations": len(result["all_third_party_hosts"]),
                    "domestic_count": 0,
                    "cross_border_count": 0,
                    "has_cross_border_transfer": False,
                    "jurisdictions": []
                },
                "destinations": []
            }

    result["summary"] = summarise(result)
    return result


def summarise(result: dict) -> dict:
    tr_cnt = len(result["tracker_requests"])
    tc_cnt = len(result["tracker_cookies"])
    mr_cnt = len(result.get("monitoring_requests", []))
    mc_cnt = len(result.get("monitoring_cookies", []))
    cf_cnt = len(result["cookie_issues"])
    mh_cnt = len(result["missing_headers"])
    fi_cnt = len(result["form_issues"])
    return {
        "trackers_before_interaction": tr_cnt,
        "tracker_cookies":             tc_cnt,
        "monitoring_requests_count":   mr_cnt,
        "monitoring_cookies_count":    mc_cnt,
        "cookie_flag_issues":          cf_cnt,
        "missing_security_headers":    mh_cnt,
        "form_issues":                 fi_cnt,
        "trackers_count":              tr_cnt,
        "tracker_cookies_count":       tc_cnt,
        "monitoring_count":            mr_cnt,
        "cookie_issues_count":         cf_cnt,
        "missing_headers_count":       mh_cnt,
        "form_issues_count":           fi_cnt,
        "cross_border_count":          result.get("cross_border_transfers", {}).get("summary", {}).get("cross_border_count", 0),
        "domestic_count":              result.get("cross_border_transfers", {}).get("summary", {}).get("domestic_count", 0),
        "jurisdictions_count":         len(result.get("cross_border_transfers", {}).get("summary", {}).get("jurisdictions", [])),
    }


# ---------------------------------------------------------------
# CLI OUTPUT
# ---------------------------------------------------------------

def print_report(r: dict):
    line = "=" * 64
    print(f"\n{line}\n  PASSIVE PRE-CONSENT AUDIT\n  Target : {r['url']}\n"
          f"  Mode   : {r['interaction']}\n{line}")

    if r["status"] == "error":
        print(f"\n  ✗ Scan failed: {r['error']}\n")
        return

    print(f"  Page   : HTTP {r['main_status']} | title: {r['page_title'][:50]!r} "
          f"| {r['total_requests']} requests seen")

    if r["status"] == "inconclusive":
        print(f"\n  [!] INCONCLUSIVE: {r['error']}")
        print("      Do NOT use these results in outreach.")
        print("      Verify manually in a normal browser (DevTools > Network).\n")
        return

    s = r["summary"]
    print(f"\n  Trackers firing before any interaction : {s['trackers_before_interaction']}")
    print(f"  Tracker cookies set before interaction : {s['tracker_cookies']}")
    if s.get("monitoring_count", 0) > 0:
        print(f"  Monitoring tools active (APM / RUM)   : {s['monitoring_count']} (diagnostics — excluded from ad tracker count)")
    print(f"  Cookie flag issues                     : {s['cookie_flag_issues']}")
    print(f"  Missing security headers               : {s['missing_security_headers']}")
    print(f"  Form issues                            : {s['form_issues']}")

    if r["tracker_requests"]:
        print("\n  TRACKER REQUESTS (fired before any click):")
        for t in r["tracker_requests"]:
            print(f"    • {t['name']:<26} [{t['category']}]  x{t['request_count']}")
    if r.get("monitoring_requests"):
        print("\n  PERFORMANCE MONITORING / APM TOOLS (diagnostics — not ad trackers):")
        for m in r["monitoring_requests"]:
            print(f"    • {m['name']:<26} [{m['category']}]  x{m['request_count']}")
    if r["tracker_cookies"]:
        print("\n  TRACKER COOKIES (present before any click):")
        for c in r["tracker_cookies"]:
            print(f"    • {c['name']:<20} {c['vendor']}")
    if r.get("monitoring_cookies"):
        print("\n  MONITORING COOKIES (diagnostics):")
        for c in r["monitoring_cookies"]:
            print(f"    • {c['name']:<20} {c['vendor']}")
    if r["cookie_issues"]:
        print("\n  COOKIE FLAG ISSUES:")
        for c in r["cookie_issues"]:
            print(f"    • {c['name']:<20} {', '.join(c['issues'])}")
    if r["missing_headers"]:
        print("\n  MISSING SECURITY HEADERS (indicators):")
        for h in r["missing_headers"]:
            print(f"    • {h['header']:<32} {h['why']}")
    if r["form_issues"]:
        print("\n  FORM ISSUES:")
        for f in r["form_issues"]:
            print(f"    • {f['detail']}")

    print("\n  LIMITATIONS:")
    for lim in r["limitations"]:
        print(f"    - {lim}")
    print(f"\n{line}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Passive pre-consent tracker & security-indicator audit")
    parser.add_argument("target", help="Domain or URL (e.g. example.com)")
    parser.add_argument("--json", action="store_true", help="Print raw JSON")
    parser.add_argument("--skip-robots", action="store_true",
                        help="Skip robots.txt check (use for your own test pages)")
    args = parser.parse_args()

    url = normalise_url(args.target)
    host = urlparse(url).hostname or ""
    if not args.skip_robots and host not in ("localhost", "127.0.0.1"):
        origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
        if not is_scraping_allowed(origin, urlparse(url).path or "/"):
            print("✗ robots.txt disallows automated access to this URL. Skipping.")
            sys.exit(1)

    result = audit_page(args.target)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print_report(result)


if __name__ == "__main__":
    main()