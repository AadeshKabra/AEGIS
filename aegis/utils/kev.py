"""
CISA KEV (Known Exploited Vulnerabilities) catalog integration.

Downloads the catalog once per session, caches it in memory, and exposes
a simple lookup: given a CVE ID, return whether it's in the KEV list and
its mandatory remediation due date.
"""

import logging
import requests
from datetime import date

from aegis.utils import terminal_ui as ui

logger = logging.getLogger(__name__)

_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

_cache: dict[str, dict] | None = None


def _fetch_catalog() -> dict[str, dict]:
    """Download the KEV catalog and build a CVE-ID -> entry lookup dict."""
    global _cache
    if _cache is not None:
        return _cache

    try:
        with ui.spinner("Fetching CISA KEV catalog..."):
            resp = requests.get(_KEV_URL, timeout=30)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        logger.warning("Failed to fetch CISA KEV catalog: %s", exc)
        ui.print_info("CISA KEV catalog unavailable — skipping KEV enrichment.")
        _cache = {}
        return _cache

    vulns = data.get("vulnerabilities", [])
    _cache = {}
    for entry in vulns:
        cve_id = entry.get("cveID", "")
        if cve_id:
            _cache[cve_id] = {
                "vendor": entry.get("vendorProject", ""),
                "product": entry.get("product", ""),
                "date_added": entry.get("dateAdded", ""),
                "due_date": entry.get("dueDate", ""),
                "short_description": entry.get("shortDescription", ""),
                "required_action": entry.get("requiredAction", ""),
            }

    ui.print_info(f"CISA KEV catalog loaded — {len(_cache)} known exploited vulnerabilities.")
    return _cache


def lookup(cve_id: str) -> dict | None:
    """
    Look up a CVE in the KEV catalog.

    Returns a dict with KEV metadata if found, or None.
    """
    catalog = _fetch_catalog()
    return catalog.get(cve_id)


def enrich_vuln(vuln: dict) -> dict:
    """
    Add KEV fields to a vulnerability dict in-place.

    Sets:
        vuln["kev_listed"]  = True/False
        vuln["kev_due_date"] = "YYYY-MM-DD" or ""
        vuln["kev_action"]   = required action text or ""
    """
    cve_id = vuln.get("cve_id", "")
    entry = lookup(cve_id)

    if entry:
        vuln["kev_listed"] = True
        vuln["kev_due_date"] = entry.get("due_date", "")
        vuln["kev_action"] = entry.get("required_action", "")
    else:
        vuln.setdefault("kev_listed", False)
        vuln.setdefault("kev_due_date", "")
        vuln.setdefault("kev_action", "")

    return vuln


def kev_deadline_as_date(vuln: dict) -> date | None:
    """Parse the KEV due date string into a date object, or None."""
    raw = vuln.get("kev_due_date", "")
    if not raw:
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def reset_cache() -> None:
    """Clear the in-memory catalog (useful for testing)."""
    global _cache
    _cache = None
