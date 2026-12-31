
# ---------------------------------------------------------------
# ADVANCED STATUTORY AUDITORS: DATA RETENTION (SEC 8) & CHILDREN (SEC 9)
# ---------------------------------------------------------------

def audit_retention_nlp(text: str) -> dict:
    """
    Performs spaCy linguistic extraction and semantic classification on data retention:
    - Detects concrete, purpose-bound retention schedules (DPDP compliant)
    - Flags vague, indefinite catch-alls ('retain indefinitely', 'at our sole discretion')
      as non-compliant with DPDP Section 8(7).
    """
    if not text:
        return {
            "compliant": False,
            "clarity_level": "Missing Retention Policy",
            "concrete_indicators": [],
            "vague_indicators": [],
            "sample_sentences": [],
            "notes": "No privacy documentation or retention policy text could be retrieved."
        }

    doc = nlp(text[:35000]) if SPACY_AVAILABLE else None
    retention_sentences = []

    if doc:
        for sent in doc.sents:
            s_text = sent.text.strip()
            if len(s_text) > 25 and re.search(r'\b(retain|retention|store|storage|keep|delete|deletion|erasure|purge)\b', s_text, re.I):
                retention_sentences.append(s_text)
    else:
        for line in text.splitlines():
            line = line.strip()
            if len(line) > 25 and re.search(r'\b(retain|retention|store|storage|keep|delete|deletion|erasure|purge)\b', line, re.I):
                retention_sentences.append(line)

    if not retention_sentences:
        return {
            "compliant": False,
            "clarity_level": "Missing Retention Policy",
            "concrete_indicators": [],
            "vague_indicators": [],
            "sample_sentences": [],
            "notes": "No data retention criteria or erasure schedules found in privacy documentation."
        }

    full_retention_text = " ".join(retention_sentences)

    # 1. Concrete, purpose-bound criteria
    concrete_patterns = [
        r'\b\d+\s*(?:days?|months?|years?)\b',
        r'\b(?:one|two|three|five|seven|ten)\s*(?:days?|months?|years?)\b',
        r'\b(?:statutory|companies act|income tax|limitation act|legal obligation|regulatory requirement)\b',
        r'\b(?:upon fulfillment of purpose|until account closure|after account deletion|upon consent withdrawal)\b'
    ]
    concrete_found = []
    for pat in concrete_patterns:
        m = re.findall(pat, full_retention_text, re.IGNORECASE)
        if m:
            concrete_found.extend(m)

    # 2. Vague / Indefinite indicators (Catch-alls)
    vague_patterns = [
        r'\b(?:indefinitely|unlimited period|unlimited time)\b',
        r'\b(?:as long as we deem necessary|as we see fit|at our sole discretion)\b',
        r'\b(?:for an extended period|without limitation|as permitted by us)\b',
        r'\b(?:retain indefinitely|keep indefinitely)\b'
    ]
    vague_found = []
    for pat in vague_patterns:
        m = re.findall(pat, full_retention_text, re.IGNORECASE)
        if m:
            vague_found.extend(m)

    if vague_found and not concrete_found:
        clarity = "Vague / Indefinite Catch-All"
        compliant = False
        notes = f"Privacy policy relies on indefinite retention language ('{vague_found[0]}'), violating Section 8(7) purpose-based erasure requirements."
    elif concrete_found:
        clarity = "Concrete & Purpose-Bound"
        compliant = True
        notes = f"Explicit retention criteria detected: {', '.join(set(concrete_found[:3]))}."
    else:
        clarity = "General Retention Mention"
        compliant = True
        notes = "Data retention mentioned in general terms without explicit durations."

    return {
        "compliant": compliant,
        "clarity_level": clarity,
        "concrete_indicators": list(set(concrete_found[:5])),
        "vague_indicators": list(set(vague_found[:5])),
        "sample_sentences": retention_sentences[:3],
        "notes": notes
    }


def audit_children_safeguards(text: str, passive_audit: dict = None) -> dict:
    """
    Audits DPDP Section 9 Children's Data Safeguards:
    1. Checks for verifiable parental consent or minor disclaimers (under 18).
    2. Prohibits behavioral tracking or targeted advertising directed at children.
    """
    text_lower = (text or "").lower()

    child_keywords = ["child", "children", "minor", "under 18", "under 13", "parental consent", "guardian consent"]
    mentions_children = any(k in text_lower for k in child_keywords)

    parental_patterns = [
        r'\b(?:parental consent|consent of parent|verifiable consent|guardian consent)\b',
        r'\b(?:not directed to children|not intended for (?:individuals|children) under 18|do not knowingly collect)\b',
        r'\b(?:must be at least 18|under the age of 18 years?)\b'
    ]
    parental_clauses = []
    for pat in parental_patterns:
        m = re.findall(pat, text_lower)
        if m:
            parental_clauses.extend(m)

    has_safeguard_clause = bool(parental_clauses)

    ad_trackers = []
    if passive_audit:
        for t in passive_audit.get("tracker_requests", []):
            if t.get("category") in ("advertising", "session_replay"):
                ad_trackers.append(t.get("name"))

    if mentions_children and not has_safeguard_clause:
        status = "Section 9 Concern: Children Mentioned without Verifiable Consent Framework"
        compliant = False
        notes = "The service references minors but lacks explicit verifiable parental consent procedures."
    elif not mentions_children and ad_trackers:
        status = "Section 9 Exposure: Behavioral Tracking Active without Age Gating"
        compliant = False
        notes = f"Behavioral tracking tags ({', '.join(ad_trackers[:2])}) active without demonstrated age verification or parental consent gating."
    elif has_safeguard_clause:
        if ad_trackers:
            status = "Conditional: Age Disclaimer Present, but Ad Pixels Active on First Load"
            compliant = True
            notes = f"Parental/minor clause documented, but {len(ad_trackers)} advertising/session replay tracker(s) active on first load."
        else:
            status = "Compliant: Minor Safeguards Documented & Zero Ad Tracking"
            compliant = True
            notes = "Children's privacy safeguards documented and zero behavioral advertising trackers detected."
    else:
        status = "No Children's Data Policy Documented"
        compliant = False
        notes = "No children's data policy or minor safeguards documented under DPDP Section 9."

    return {
        "compliant": compliant,
        "status": status,
        "clarity_level": status,
        "mentions_children": mentions_children,
        "has_safeguard_clause": has_safeguard_clause,
        "parental_consent_clauses": list(set(parental_clauses)),
        "risk_factors": [
            f"Active behavioral tracking tag detected: {t} (Section 9(3) prohibits tracking/targeted ads for children)"
            for t in ad_trackers
        ] if ad_trackers else [],
        "ad_trackers_detected": ad_trackers,
        "notes": notes
    }



def _probe_url_status(url: str, timeout_s: float = 4.5) -> int | None:
    """Lightweight HTTP HEAD/GET probe returning status code or None on connection error."""
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    for method in ("HEAD", "GET"):
        try:
            req = urllib.request.Request(url, headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return int(getattr(resp, "status", 200))
        except urllib.error.HTTPError as he:
            if method == "HEAD" and he.code in (403, 405):
                continue
            return int(he.code)
        except Exception:
            if method == "HEAD":
                continue
            return None
    return None


def audit_dsar_mechanisms(crawl_result: dict, text: str = "") -> dict:
    """
    Audits DPDP Chapter III Data Principal Rights & DSAR Channels:
    - Inspects crawled compliance pages and homepage for actionable rights portals / forms
    - Probes discovered HTTP(S) DSAR links for live HTTP 200 availability vs broken 404s
    - Evaluates email fallback channels vs self-service portal mechanisms
    """
    candidate_links = []
    seen = set()
    has_interactive_form = False

    hp_sig = crawl_result.get("homepage_dsar_signals") or {}
    if hp_sig.get("has_interactive_form"):
        has_interactive_form = True
    for item in hp_sig.get("links", []):
        u = item.get("url")
        if u and u not in seen:
            seen.add(u)
            candidate_links.append(item)

    for page_data in crawl_result.get("pages_found", {}).values():
        if page_data.get("has_interactive_form"):
            has_interactive_form = True
        for item in page_data.get("dsar_links", []):
            u = item.get("url")
            if u and u not in seen:
                seen.add(u)
                candidate_links.append(item)

    http_candidates = [c for c in candidate_links if c["url"].startswith(("http://", "https://"))]
    mailto_channels = [c["url"].replace("mailto:", "") for c in candidate_links if c["url"].startswith("mailto:")]

    # Also detect privacy/grievance emails mentioned in policy text
    text_emails = re.findall(r"(?:privacy|dpo|grievance|dataprotection|support)[\w.+-]*@[\w-]+\.[a-zA-Z]{2,}", text or "", re.I)
    for em in text_emails:
        if em.lower() not in [m.lower() for m in mailto_channels]:
            mailto_channels.append(em)

    # Probe up to 3 top HTTP DSAR links (prioritizing dedicated request/portal/delete links)
    priority_terms = ("dsar", "request", "delete", "erase", "privacyportal", "securiti", "onetrust", "opt", "grievance")
    http_candidates.sort(
        key=lambda c: sum(1 for t in priority_terms if t in (c["label"] + " " + c["url"]).lower()),
        reverse=True,
    )

    probed_urls = []
    broken_links = []
    live_portals = []

    for c in http_candidates[:3]:
        u = c["url"]
        if u.startswith(("http://127.0.0.1", "http://localhost")) or not u.startswith(("http://", "https://")):
            status = _probe_url_status(u, timeout_s=2.5)
        else:
            status = _probe_url_status(u, timeout_s=4.5)
        is_live = status is not None and 200 <= status < 400
        entry = {
            "label": c.get("label", "DSAR Link"),
            "url": u,
            "http_status": status,
            "live": is_live,
        }
        probed_urls.append(entry)
        if is_live:
            live_portals.append(entry)
        elif status is not None and status >= 400:
            broken_links.append(entry)

    if live_portals:
        mechanism_type = "Web Portal (Live)"
        clarity_level = "Verified Interactive / Web Portal"
        compliant = True
        notes = f"Detected {len(live_portals)} active Data Principal rights link(s) returning HTTP 2xx/3xx."
        if broken_links:
            notes += f" Warning: {len(broken_links)} additional rights link(s) returned error status."
    elif has_interactive_form:
        mechanism_type = "Interactive Form"
        clarity_level = "Embedded Web Form Detected"
        compliant = True
        notes = "An interactive privacy / grievance / data request form was found in the policy DOM."
    elif broken_links:
        mechanism_type = "Broken Portal Link"
        clarity_level = "Broken DSAR Link Detected"
        compliant = False
        notes = f"Found {len(broken_links)} rights/DSAR link(s) returning HTTP {broken_links[0]['http_status']} (unreachable)."
    elif mailto_channels:
        mechanism_type = "Email Channel Only"
        clarity_level = "Manual Email Channel Only"
        compliant = True
        notes = f"No automated DSAR portal found; relies on email contact ({mailto_channels[0]})."
    else:
        mechanism_type = "Missing"
        clarity_level = "No Actionable DSAR Channel"
        compliant = False
        notes = "No interactive DSAR form, live rights portal, or dedicated privacy inquiry email found."

    return {
        "compliant": compliant,
        "mechanism_type": mechanism_type,
        "clarity_level": clarity_level,
        "has_interactive_form": has_interactive_form,
        "dsar_urls": probed_urls,
        "broken_links": broken_links,
        "email_channels": mailto_channels[:4],
        "notes": notes,
    }


_dsar_cache = {}

def get_dsar_audit_result(base_url: str) -> dict:
    return _dsar_cache.get(base_url, {})

# Cache for specialized detail objects
_retention_cache = {}
_children_cache = {}

def get_retention_audit_result(base_url: str) -> dict:
    return _retention_cache.get(base_url, {})

def get_children_audit_result(base_url: str) -> dict:
    return _children_cache.get(base_url, {})

# auditor.py
import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import re
import urllib.request
import urllib.error
import spacy
from rules import DPDP_RULES
from verifier import verify_contacts

# Load spaCy model once at module level
try:
    nlp = spacy.load("en_core_web_sm")
    SPACY_AVAILABLE = True
except OSError:
    print("[WARNING] spaCy model not found. Contextual checks will use basic keyword matching.")
    print("Run: python -m spacy download en_core_web_sm")
    SPACY_AVAILABLE = False

# Module-level cache — verify_contacts() runs only ONCE per scan
_verification_cache = {}


# ---------------------------------------------------------------
# CHECK FUNCTIONS
# ---------------------------------------------------------------

def check_page_exists(crawl_result: dict, target_keyword: str) -> bool:
    target_l = target_keyword.lower()
    for label, page_data in crawl_result.get("pages_found", {}).items():
        if target_l in label.lower():
            return True
        if target_l in page_data.get("url", "").lower():
            return True
        text_preview = page_data.get("text", "")[:5000].lower()
        if f"{target_l} policy" in text_preview or f"{target_l} notice" in text_preview:
            return True
    return False


def check_keyword_exact(text: str, keywords: list) -> bool:
    text_lower = text.lower()
    for keyword in keywords:
        pattern = r'\b' + re.escape(keyword.lower()) + r'\b'
        if re.search(pattern, text_lower):
            return True
    return False


def check_keyword_context(text: str, keywords: list) -> bool:
    if not SPACY_AVAILABLE:
        text_lower = text.lower()
        return any(kw.lower() in text_lower for kw in keywords)

    text_sample    = text[:30000]
    text_lower_full = text.lower()

    for keyword in keywords:
        if keyword.lower() in text_lower_full:
            return True

    doc = nlp(text_sample)
    keyword_roots = set()
    for keyword in keywords:
        kw_doc = nlp(keyword)
        for token in kw_doc:
            if not token.is_stop:
                keyword_roots.add(token.lemma_.lower())

    for sent in doc.sents:
        sent_lemmas = {token.lemma_.lower() for token in sent if not token.is_stop}
        if keyword_roots.intersection(sent_lemmas):
            return True

    return False


def check_email_pattern(text: str, patterns: list) -> bool:
    text_lower = text.lower()
    for pattern in patterns:
        matches = re.findall(pattern, text_lower, re.IGNORECASE)
        if matches:
            return True
    return False


def check_homepage_html(homepage_html: str, keywords: list) -> bool:
    html_lower = homepage_html.lower()
    for keyword in keywords:
        if keyword.lower() in html_lower:
            return True
    return False


def check_contact_authentic(
    rule_id:          str,
    crawl_result:     dict,
    base_url:         str,
    prospecting_mode: bool = True
) -> bool:
    """
    Routes DPDP-11 and DPDP-12 checks to verifier.py.
    Caches the verification result so verify_contacts() only
    runs once per scan regardless of how many rules use it.
    """
    global _verification_cache

    if base_url not in _verification_cache:
        all_text = "\n\n".join(
            page["text"]
            for page in crawl_result.get("pages_found", {}).values()
        )
        if not all_text:
            _verification_cache[base_url] = None
        else:
            _verification_cache[base_url] = verify_contacts(
                all_text, base_url, prospecting_mode=prospecting_mode
            )

    verification = _verification_cache.get(base_url)

    if verification is None:
        return False

    # DPDP-11 — Email authenticity
    if rule_id == "DPDP-11":
        if not verification.get("emails_found"):
            return False
        email_failures = [
            f for f in verification.get("failures", [])
            if f.lower().startswith("email")
        ]
        return len(email_failures) == 0

    # DPDP-12 — Name authenticity
    if rule_id == "DPDP-12":
        if not verification.get("names_found"):
            return False
        name_failures = [
            f for f in verification.get("failures", [])
            if f.lower().startswith("name")
        ]
        return len(name_failures) == 0

    return False


def get_verification_result(base_url: str) -> dict | None:
    """
    Returns the cached verification result for a given URL.
    Called by scanner.py after run_audit() to include the full
    verification data in the report dictionary for the PDF.
    Returns None if no verification was run (e.g. no pages crawled).
    """
    return _verification_cache.get(base_url)


# ---------------------------------------------------------------
# HELPER: Get text for a given target_page setting
# ---------------------------------------------------------------

def get_text_for_target(crawl_result: dict, target_page: str) -> str:
    pages = crawl_result.get("pages_found", {})

    if target_page == "homepage":
        return ""
    elif target_page == "any":
        return "\n\n---PAGE BREAK---\n\n".join(
            page["text"] for page in pages.values()
        )
    else:
        matched_texts = []
        for label, page_data in pages.items():
            if target_page.lower() in label.lower():
                matched_texts.append(page_data["text"])
        return "\n\n".join(matched_texts) if matched_texts else ""


# ---------------------------------------------------------------
# MASTER AUDIT RUNNER
# ---------------------------------------------------------------

def run_audit(
    crawl_result:     dict,
    homepage_html:    str = "",
    prospecting_mode: bool = True,
    passive_audit:    dict = None
) -> dict:
    """
    Runs all DPDP rules against the crawled content.
    Returns a dict of {rule_id: {label, passed, severity, ...}}.
    """
    global _verification_cache
    _verification_cache = {}  # Reset cache for each new scan

    base_url     = crawl_result.get("base_url", "")
    audit_results = {}

    print(f"\n{'=' * 60}")
    print(f"  RUNNING DPDP COMPLIANCE AUDIT")
    print(f"  Target: {base_url}")
    print(f"  Rules to check: {len(DPDP_RULES)}")
    print(f"{'=' * 60}\n")

    for rule in DPDP_RULES:
        rule_id    = rule["id"]
        check_type = rule["check_type"]
        target     = rule["target_page"]
        keywords   = rule["keywords"]
        passed     = False

        text = get_text_for_target(crawl_result, target)

        if check_type == "page_exists":
            passed = check_page_exists(crawl_result, keywords[0])

        elif check_type == "keyword_exact":
            passed = check_keyword_exact(text, keywords) if text else False

        elif check_type == "keyword_context":
            passed = check_keyword_context(text, keywords) if text else False

        elif check_type == "email_pattern":
            passed = check_email_pattern(text, keywords) if text else False

        elif check_type == "homepage_html":
            passed = check_homepage_html(homepage_html, keywords) if homepage_html else False

        elif check_type == "contact_authentic":
            passed = check_contact_authentic(rule_id, crawl_result, base_url, prospecting_mode=prospecting_mode)

        # ── Specialized NLP enhancements for DPDP-06 & DPDP-10 ───
        if rule_id == "DPDP-06":
            retention_res = audit_retention_nlp(text)
            passed = retention_res["compliant"]
            _retention_cache[base_url] = retention_res

        if rule_id == "DPDP-07":
            dsar_res = audit_dsar_mechanisms(crawl_result, text=text)
            _dsar_cache[base_url] = dsar_res

        if rule_id == "DPDP-10":
            children_res = audit_children_safeguards(text, passive_audit=passive_audit)
            passed = children_res["compliant"]
            _children_cache[base_url] = children_res

        audit_results[rule_id] = {
            "label":          rule["label"],
            "description":    rule["description"],
            "severity":       rule["severity"],
            "passed":         passed,
            "check_type":     check_type,
            "recommendation": rule.get("recommendation", "")
        }

        status_icon = "[PASS]" if passed else "[FAIL]"
        print(f"  [{rule_id}] {status_icon} - {rule['label']} ({rule['severity']})")

    print(f"\n{'=' * 60}\n")

    return audit_results