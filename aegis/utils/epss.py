"""
EPSS (Exploit Prediction Scoring System) integration.

Queries the FIRST.org EPSS API to get the probability (0-1) that a CVE
will be exploited in the next 30 days.  Supports batch lookups and
caches results in memory for the duration of the session.
"""

import logging
import requests

from aegis.utils import terminal_ui as ui

logger = logging.getLogger(__name__)

_EPSS_API = "https://api.first.org/data/v1/epss"
_MAX_QUERY_LEN = 1900  # stay under the 2000-char param limit

_cache: dict[str, dict] = {}


def _fetch_batch(cve_ids: list[str]) -> dict[str, dict]:
    """Query EPSS for a batch of CVE IDs and return a CVE->data dict."""
    uncached = [c for c in cve_ids if c not in _cache]
    if not uncached:
        return {c: _cache[c] for c in cve_ids if c in _cache}

    chunks: list[list[str]] = []
    current: list[str] = []
    current_len = 0
    for cve in uncached:
        addition = len(cve) + 1  # +1 for comma
        if current_len + addition > _MAX_QUERY_LEN and current:
            chunks.append(current)
            current = []
            current_len = 0
        current.append(cve)
        current_len += addition
    if current:
        chunks.append(current)

    for chunk in chunks:
        csv_ids = ",".join(chunk)
        try:
            resp = requests.get(
                _EPSS_API,
                params={"cve": csv_ids},
                timeout=20,
            )
            resp.raise_for_status()
            data = resp.json()
            for entry in data.get("data", []):
                cve_id = entry.get("cve", "")
                if cve_id:
                    _cache[cve_id] = {
                        "epss_score": _safe_float(entry.get("epss")),
                        "epss_percentile": _safe_float(entry.get("percentile")),
                    }
        except Exception as exc:
            logger.warning("EPSS batch query failed: %s", exc)

    for cve in uncached:
        _cache.setdefault(cve, {"epss_score": 0.0, "epss_percentile": 0.0})

    return {c: _cache[c] for c in cve_ids if c in _cache}


def lookup(cve_id: str) -> dict:
    """
    Look up a single CVE.

    Returns {"epss_score": float, "epss_percentile": float}.
    """
    result = _fetch_batch([cve_id])
    return result.get(cve_id, {"epss_score": 0.0, "epss_percentile": 0.0})


def bulk_enrich(vulns: list[dict]) -> list[dict]:
    """
    Enrich a list of vulnerability dicts with EPSS scores in-place.

    Performs a single batched API call for efficiency, then tags each vuln
    with epss_score and epss_percentile.
    """
    cve_ids = [v.get("cve_id", "") for v in vulns if v.get("cve_id")]
    if not cve_ids:
        return vulns

    with ui.spinner(f"Fetching EPSS scores for {len(cve_ids)} CVE(s)..."):
        results = _fetch_batch(cve_ids)

    tagged = 0
    for vuln in vulns:
        cve_id = vuln.get("cve_id", "")
        data = results.get(cve_id, {})
        vuln["epss_score"] = data.get("epss_score", 0.0)
        vuln["epss_percentile"] = data.get("epss_percentile", 0.0)
        if vuln["epss_score"] > 0:
            tagged += 1

    ui.print_info(f"EPSS scores retrieved — {tagged}/{len(cve_ids)} CVE(s) have non-zero scores.")
    return vulns


def _safe_float(val) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return 0.0


def reset_cache() -> None:
    """Clear the in-memory cache (useful for testing)."""
    _cache.clear()
