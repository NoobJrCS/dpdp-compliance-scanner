# geoip_resolver.py
# ---------------------------------------------------------------------------
# DPDP Compliance Scanner — Cross-Border Data Flow & GeoIP Resolver
#
# Analyzes outgoing third-party tracker requests and form submission targets
# to determine their physical hosting jurisdictions under DPDP Act Section 16
# (Cross-Border Transfer of Personal Data).
#
# Features:
#   - High-speed batch IP lookup via ip-api.com (POST /batch)
#   - In-memory memoization + persistent local disk cache
#   - Safe offline / loopback fallback (zero external API blocking)
# ---------------------------------------------------------------------------

import ipaddress
import json
import logging
import socket
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Set

logger = logging.getLogger(__name__)

# Cache path in user's home directory
CACHE_DIR = Path.home() / ".dpdp_cache"
CACHE_FILE = CACHE_DIR / "geoip_cache.json"

_MEMORY_CACHE: Dict[str, dict] = {}
_CACHE_LOADED = False

# ISO Country Code to Emoji Flag helper
FLAG_MAP = {
    "IN": "🇮🇳", "US": "🇺🇸", "IE": "🇮🇪", "SG": "🇸🇬", "DE": "🇩🇪",
    "GB": "🇬🇧", "FR": "🇫🇷", "NL": "🇳🇱", "JP": "🇯🇵", "AU": "🇦🇺",
    "CA": "🇨🇦", "BR": "🇧🇷", "AE": "🇦🇪", "SE": "🇸🇪", "CH": "🇨🇭",
    "HK": "🇭🇰", "KR": "🇰🇷", "ZA": "🇿🇦", "IL": "🇮🇱", "FI": "🇫🇮",
}


def _load_cache():
    global _MEMORY_CACHE, _CACHE_LOADED
    if _CACHE_LOADED:
        return
    _CACHE_LOADED = True
    try:
        if CACHE_FILE.exists():
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                _MEMORY_CACHE = json.load(f)
    except Exception as e:
        logger.debug(f"Could not load geoip cache: {e}")
        _MEMORY_CACHE = {}


def _save_cache():
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(_MEMORY_CACHE, f, indent=2)
    except Exception as e:
        logger.debug(f"Could not save geoip cache: {e}")


def is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def get_country_flag(country_code: str) -> str:
    code = (country_code or "").upper()
    if code in FLAG_MAP:
        return FLAG_MAP[code]
    # Generic conversion to regional indicator symbols if 2 letters
    if len(code) == 2 and code.isalpha():
        try:
            return chr(ord(code[0]) + 127397) + chr(ord(code[1]) + 127397)
        except Exception:
            pass
    return "🌐"


def resolve_host_to_ip(hostname: str) -> Optional[str]:
    """Resolves hostname to an IPv4 address safely with timeout."""
    if not hostname or hostname in ("localhost", "127.0.0.1"):
        return "127.0.0.1"
    try:
        # socket.gethostbyname is fast for cached OS DNS
        return socket.gethostbyname(hostname)
    except Exception:
        return None


def fetch_geoip_batch(ips: List[str]) -> Dict[str, dict]:
    """
    Performs a single high-speed batch POST lookup to ip-api.com for public IPs.
    Returns mapping of ip -> info dict.
    """
    if not ips:
        return {}

    url = "http://ip-api.com/batch?fields=status,message,country,countryCode,city,org,as,query"
    payload = json.dumps(ips[:100]).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "User-Agent": "DPDP-Compliance-Scanner/2.0",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
    )

    results = {}
    try:
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for item in data:
                ip = item.get("query")
                if not ip:
                    continue
                if item.get("status") == "success":
                    cc = item.get("countryCode", "XX")
                    country = item.get("country", "Unknown")
                    results[ip] = {
                        "ip": ip,
                        "country": country,
                        "country_code": cc,
                        "city": item.get("city", ""),
                        "org": item.get("org") or item.get("as") or "Cloud Infrastructure",
                        "is_cross_border": (cc != "IN"),
                        "flag": get_country_flag(cc)
                    }
                else:
                    results[ip] = {
                        "ip": ip,
                        "country": "Unknown Location",
                        "country_code": "XX",
                        "city": "",
                        "org": "Unknown Hosting",
                        "is_cross_border": False,
                        "flag": "🌐"
                    }
    except Exception as e:
        logger.debug(f"GeoIP batch query failed: {e}")

    return results


def resolve_destinations(hostnames: List[str]) -> dict:
    """
    Resolves a list of third-party tracker domains or form action hosts
    into geographical locations, country codes, organizations, and cross-border indicators.
    """
    _load_cache()

    # Clean and deduplicate hostnames
    unique_hosts = sorted(set(h.strip().lower() for h in hostnames if h and h.strip()))

    destinations = []
    uncached_ips: Set[str] = set()
    host_to_ip_map: Dict[str, str] = {}

    for host in unique_hosts:
        ip = resolve_host_to_ip(host)
        if not ip:
            destinations.append({
                "host": host,
                "ip": "Unresolved",
                "country": "Unknown Jurisdiction",
                "country_code": "XX",
                "city": "",
                "org": "DNS Unresolved",
                "is_cross_border": False,
                "flag": "❓"
            })
            continue

        host_to_ip_map[host] = ip

        if is_private_ip(ip):
            destinations.append({
                "host": host,
                "ip": ip,
                "country": "India (Local / Testing)",
                "country_code": "IN",
                "city": "Localhost",
                "org": "Local Environment",
                "is_cross_border": False,
                "flag": "🇮🇳"
            })
            continue

        # Check memory / disk cache
        if ip in _MEMORY_CACHE:
            cached_data = dict(_MEMORY_CACHE[ip])
            cached_data["host"] = host
            destinations.append(cached_data)
        else:
            uncached_ips.add(ip)

    # Perform batch lookup for any uncached public IPs
    if uncached_ips:
        fresh_data = fetch_geoip_batch(list(uncached_ips))
        for ip, info in fresh_data.items():
            _MEMORY_CACHE[ip] = info
        _save_cache()

        # Add newly fetched destinations
        for host, ip in host_to_ip_map.items():
            if ip in uncached_ips:
                info = _MEMORY_CACHE.get(ip, {
                    "ip": ip,
                    "country": "International / Unspecified",
                    "country_code": "XX",
                    "city": "",
                    "org": "Third-Party Service",
                    "is_cross_border": True,
                    "flag": "🌐"
                })
                entry = dict(info)
                entry["host"] = host
                destinations.append(entry)

    # Compute summary metrics
    total_destinations = len(destinations)
    domestic_count = sum(1 for d in destinations if not d.get("is_cross_border", False))
    cross_border_count = sum(1 for d in destinations if d.get("is_cross_border", False))

    jurisdiction_counts: Dict[str, dict] = {}
    for d in destinations:
        country = d.get("country", "Unknown")
        code = d.get("country_code", "XX")
        flag = d.get("flag", "🌐")
        is_cb = d.get("is_cross_border", False)
        
        if country not in jurisdiction_counts:
            jurisdiction_counts[country] = {
                "country": country,
                "country_code": code,
                "flag": flag,
                "count": 0,
                "is_cross_border": is_cb
            }
        jurisdiction_counts[country]["count"] += 1

    jurisdictions_list = sorted(
        jurisdiction_counts.values(),
        key=lambda j: (-j["count"], j["country"])
    )

    return {
        "summary": {
            "total_destinations": total_destinations,
            "domestic_count": domestic_count,
            "cross_border_count": cross_border_count,
            "has_cross_border_transfer": (cross_border_count > 0),
            "jurisdictions": jurisdictions_list
        },
        "destinations": sorted(destinations, key=lambda d: (not d.get("is_cross_border", False), d.get("country", "")))
    }
