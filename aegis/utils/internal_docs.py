"""
Internal system documentation loader.

Loads architecture metadata and change history YAML files, indexes them
by system name, and provides helpers to enrich vulnerability and system
dicts with operational context (network zone, data classification, RTO,
incident counts, past upgrade outcomes, known issues).
"""

import logging
from datetime import date
from pathlib import Path

import yaml

from aegis.utils import terminal_ui as ui

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------ #
# Loaders                                                              #
# ------------------------------------------------------------------ #

def load_architecture(path: str) -> dict[str, dict]:
    """Load architecture.yaml and return a dict keyed by system name."""
    data = _load_yaml(path)
    if not data:
        return {}

    index: dict[str, dict] = {}
    for entry in data.get("systems", []):
        name = entry.get("name", "")
        if name:
            index[name] = {
                "network_zone": entry.get("network_zone", "unknown"),
                "data_classification": entry.get("data_classification", "internal"),
                "rto_hours": entry.get("rto_hours", 24),
                "rpo_hours": entry.get("rpo_hours", 24),
                "architecture_notes": entry.get("architecture_notes", ""),
                "known_issues": entry.get("known_issues", []),
            }

    ui.print_info(f"Architecture metadata loaded — {len(index)} system(s).")
    return index


def load_change_history(path: str) -> dict[str, dict]:
    """Load change_history.yaml and return a dict keyed by system name."""
    data = _load_yaml(path)
    if not data:
        return {}

    index: dict[str, dict] = {}
    for entry in data.get("systems", []):
        name = entry.get("name", "")
        if not name:
            continue

        incidents = entry.get("incidents", [])
        past_upgrades = entry.get("past_upgrades", [])
        rollback_count = sum(
            1 for u in past_upgrades if u.get("outcome") == "rollback"
        )
        downtime_vals = [
            u.get("downtime_minutes", 0) for u in past_upgrades
            if isinstance(u.get("downtime_minutes"), (int, float))
        ]
        avg_downtime = (
            round(sum(downtime_vals) / len(downtime_vals))
            if downtime_vals else 0
        )

        index[name] = {
            "last_patched": entry.get("last_patched", ""),
            "patch_frequency": entry.get("patch_frequency", "unknown"),
            "incidents": incidents,
            "incident_count": len(incidents),
            "security_incident_count": sum(
                1 for i in incidents if i.get("type") == "security"
            ),
            "past_upgrades": past_upgrades,
            "rollback_count": rollback_count,
            "avg_downtime_minutes": avg_downtime,
        }

    ui.print_info(f"Change history loaded — {len(index)} system(s).")
    return index


# ------------------------------------------------------------------ #
# Enrichment helpers                                                   #
# ------------------------------------------------------------------ #

def get_arch_context(system_name: str, arch: dict[str, dict]) -> dict:
    """Return architecture fields for a system, with safe defaults."""
    return arch.get(system_name, {
        "network_zone": "unknown",
        "data_classification": "internal",
        "rto_hours": 24,
        "rpo_hours": 24,
        "architecture_notes": "",
        "known_issues": [],
    })


def get_history_context(system_name: str, history: dict[str, dict]) -> dict:
    """Return change-history fields for a system, with safe defaults."""
    return history.get(system_name, {
        "last_patched": "",
        "patch_frequency": "unknown",
        "incident_count": 0,
        "security_incident_count": 0,
        "rollback_count": 0,
        "avg_downtime_minutes": 0,
    })


def days_since_last_patch(system_name: str, history: dict[str, dict],
                          today: date | None = None) -> int | None:
    """Return the number of days since the system was last patched, or None."""
    today = today or date.today()
    ctx = get_history_context(system_name, history)
    raw = ctx.get("last_patched", "")
    if not raw:
        return None
    try:
        last = date.fromisoformat(raw)
        return (today - last).days
    except ValueError:
        return None


# ------------------------------------------------------------------ #
# Private helpers                                                      #
# ------------------------------------------------------------------ #

def _load_yaml(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        logger.debug("Internal doc file not found: %s", path)
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception as exc:
        logger.warning("Failed to parse internal doc YAML %s: %s", path, exc)
        return {}
