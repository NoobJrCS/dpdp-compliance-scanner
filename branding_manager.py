# branding_manager.py
# ---------------------------------------------------------------------------
# DPDP Compliance Scanner — White-Labeling & Custom Consultancy Branding
#
# Allows law firms, privacy practices, and compliance consultancies to inject
# their custom firm name, logo, auditor signature, and contact details into
# all generated PDF compliance reports.
# ---------------------------------------------------------------------------

import json
import logging
from pathlib import Path
from typing import Dict, Any

logger = logging.getLogger(__name__)

CACHE_DIR = Path.home() / ".dpdp_cache"
BRANDING_FILE = CACHE_DIR / "branding_config.json"

DEFAULT_BRANDING: Dict[str, Any] = {
    "firm_name": "DPDP Compliance Labs",
    "firm_tagline": "Statutory Privacy Audits & Regulatory Risk Benchmarking",
    "auditor_name": "Senior Compliance Analyst",
    "auditor_title": "Data Governance & Statutory Risk Practice",
    "contact_email": "reports@dpdp-compliance.in",
    "website": "https://dpdp-compliance.in",
    "logo_base64": None,
    "is_custom": False
}


def get_branding() -> Dict[str, Any]:
    """Retrieves current firm branding configuration with fallback to defaults."""
    try:
        if BRANDING_FILE.exists():
            with open(BRANDING_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
                config = dict(DEFAULT_BRANDING)
                config.update(saved)
                return config
    except Exception as e:
        logger.debug(f"Could not read branding config: {e}")

    return dict(DEFAULT_BRANDING)


def save_branding(data: Dict[str, Any]) -> Dict[str, Any]:
    """Updates and persists custom firm branding configuration."""
    current = get_branding()
    allowed_keys = [
        "firm_name", "firm_tagline", "auditor_name",
        "auditor_title", "contact_email", "website", "logo_base64"
    ]
    for k in allowed_keys:
        if k in data and data[k] is not None:
            current[k] = str(data[k]).strip() if not isinstance(data[k], type(None)) else None

    # Mark as custom if firm name is different from default
    current["is_custom"] = (current.get("firm_name") != DEFAULT_BRANDING["firm_name"])

    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with open(BRANDING_FILE, "w", encoding="utf-8") as f:
            json.dump(current, f, indent=2)
    except Exception as e:
        logger.error(f"Failed to write branding config: {e}")

    return current


def reset_branding() -> Dict[str, Any]:
    """Resets branding to factory default."""
    try:
        if BRANDING_FILE.exists():
            BRANDING_FILE.unlink()
    except Exception as e:
        logger.debug(f"Could not delete branding file: {e}")

    return dict(DEFAULT_BRANDING)
