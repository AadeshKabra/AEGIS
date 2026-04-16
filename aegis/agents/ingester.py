"""
Agent 1 — Vulnerability Ingester

Loads an enterprise system inventory (YAML), queries the NVD API for
matching CVEs, and uses the LLM to triage ambiguous matches into a
unified vulnerability list.
"""

import json
import logging
import time
import yaml
import requests
from pathlib import Path

logger = logging.getLogger(__name__)

from aegis.utils.llm_client import LLMClient
from aegis.utils.llm_json import parse_json_array_from_llm
from aegis.utils import terminal_ui as ui
from aegis.utils import config as cfg
from aegis.utils import kev as kev_catalog
from aegis.utils import epss as epss_catalog
from aegis.utils import internal_docs

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Rate-limit: 50 req/30s with key, 5 req/30s without
_DELAY_WITH_KEY = 0.6
_DELAY_WITHOUT_KEY = 6.5

_TRIAGE_SYSTEM_PROMPT = (
    "You are a vulnerability triage API. You receive CVEs and output JSON.\n"
    "RESPOND WITH ONLY A JSON OBJECT. No text before or after.\n\n"
    'Output format: {"results": [...]}\n'
    "Each item in the array:\n"
    '{"cve_id":"CVE-...","cvss_score":9.8,"severity":"critical","description":"...","exploit_available":false,"vendor_advisory":""}\n\n'
    "Rules:\n"
    "- Remove CVEs that do NOT affect the given software+version.\n"
    "- severity must be one of: critical, high, medium, low\n"
    '- If no CVEs match, return: {"results": []}\n'
    "- Output ONLY the JSON object. No explanation."
)


def run(inventory_path: str, session: dict) -> list[dict]:
    """
    Load inventory, query NVD for each software entry, triage with LLM.

    Args:
        inventory_path: Path to system inventory YAML file.
        session:        Shared session dict.

    Returns:
        List of matched vulnerability dicts.
    """
    ui.agent_header("INGESTER")

    inventory = _load_inventory(inventory_path)
    if not inventory:
        return []

    session["inventory"] = inventory

    dep_path = _find_sibling_file(inventory_path, "dependencies.yaml")
    if dep_path:
        session["dependency_map"] = _load_yaml(dep_path)
        ui.print_info(f"Loaded dependency map from {dep_path}")

    constraints_path = _find_sibling_file(inventory_path, "constraints.yaml")
    if constraints_path:
        session["constraints"] = _load_yaml(constraints_path)
        ui.print_info(f"Loaded constraints from {constraints_path}")

    arch_path = _find_sibling_file(inventory_path, "architecture.yaml")
    if arch_path:
        session["architecture"] = internal_docs.load_architecture(arch_path)

    hist_path = _find_sibling_file(inventory_path, "change_history.yaml")
    if hist_path:
        session["change_history"] = internal_docs.load_change_history(hist_path)

    # Demo / offline support: allow a sibling vulnerabilities file to seed results
    # without calling NVD. This makes demos reliable when NVD is unavailable.
    seed_json = _find_sibling_file(inventory_path, "vulnerabilities.json")
    seed_yaml = _find_sibling_file(inventory_path, "vulnerabilities.yaml")
    seed_path = seed_json or seed_yaml
    if seed_path:
        try:
            if seed_path.endswith(".json"):
                raw = json.loads(Path(seed_path).read_text(encoding="utf-8"))
            else:
                raw = _load_yaml(seed_path)
            seed = raw.get("vulnerabilities", raw) if isinstance(raw, dict) else raw
            if isinstance(seed, list):
                ui.print_info(f"Loaded seeded vulnerabilities from {seed_path}")
                all_vulns = [v for v in seed if isinstance(v, dict) and v.get("cve_id") and v.get("affected_system")]
                for v in all_vulns:
                    kev_catalog.enrich_vuln(v)
                epss_catalog.bulk_enrich(all_vulns)

                arch = session.get("architecture", {})
                history = session.get("change_history", {})
                for vuln in all_vulns:
                    sys_name = vuln.get("affected_system", "")
                    arch_ctx = internal_docs.get_arch_context(sys_name, arch)
                    vuln.setdefault("network_zone", arch_ctx.get("network_zone", "unknown"))
                    vuln.setdefault("data_classification", arch_ctx.get("data_classification", "internal"))
                    vuln.setdefault("rto_hours", arch_ctx.get("rto_hours", 24))
                    hist_ctx = internal_docs.get_history_context(sys_name, history)
                    vuln.setdefault("last_patched", hist_ctx.get("last_patched", ""))
                    vuln.setdefault("incident_count", hist_ctx.get("incident_count", 0))
                    vuln.setdefault("security_incident_count", hist_ctx.get("security_incident_count", 0))
                    vuln.setdefault("rollback_count", hist_ctx.get("rollback_count", 0))
                    vuln.setdefault("avg_downtime_minutes", hist_ctx.get("avg_downtime_minutes", 0))

                all_vulns = _dedupe_vulns(all_vulns)
                session["vulnerabilities"] = all_vulns
                ui.print_info(f"Ingestion complete — {len(all_vulns)} matched vulnerability/vulnerabilities.")
                return all_vulns
        except Exception as exc:
            ui.print_info(f"Seeded vulnerabilities load failed ({seed_path}): {exc}")

    systems = inventory.get("systems", [])
    ui.print_info(f"Inventory loaded — {len(systems)} system(s) to scan.")

    all_vulns: list[dict] = []
    llm = LLMClient()

    for system in systems:
        sys_name = system.get("name", "unknown")
        software_list = system.get("software", [])
        ui.print_info(f"Scanning system: [bold]{sys_name}[/bold] ({len(software_list)} component(s))")

        for sw in software_list:
            sw_name = sw.get("name", "")
            sw_version = sw.get("version", "")
            cpe = sw.get("cpe", "")

            raw_cves = _query_nvd(sw_name, sw_version, cpe)
            if not raw_cves:
                continue

            ui.print_info(
                f"  {sw_name} {sw_version}: {len(raw_cves)} candidate CVE(s) from NVD"
            )

            triaged = _triage_cves(llm, raw_cves, sw_name, sw_version)

            for vuln in triaged:
                vuln["affected_system"] = sys_name
                vuln["affected_software"] = f"{sw_name} {sw_version}"
                kev_catalog.enrich_vuln(vuln)
                all_vulns.append(vuln)

    all_vulns = _dedupe_vulns(all_vulns)

    kev_count = sum(1 for v in all_vulns if v.get("kev_listed"))
    if kev_count:
        ui.print_info(
            f"[bold red]CISA KEV:[/bold red] {kev_count} vulnerability/vulnerabilities "
            f"are on the Known Exploited Vulnerabilities list."
        )

    epss_catalog.bulk_enrich(all_vulns)

    arch = session.get("architecture", {})
    history = session.get("change_history", {})
    for vuln in all_vulns:
        sys_name = vuln.get("affected_system", "")
        arch_ctx = internal_docs.get_arch_context(sys_name, arch)
        vuln["network_zone"] = arch_ctx.get("network_zone", "unknown")
        vuln["data_classification"] = arch_ctx.get("data_classification", "internal")
        vuln["rto_hours"] = arch_ctx.get("rto_hours", 24)
        hist_ctx = internal_docs.get_history_context(sys_name, history)
        vuln["last_patched"] = hist_ctx.get("last_patched", "")
        vuln["incident_count"] = hist_ctx.get("incident_count", 0)
        vuln["security_incident_count"] = hist_ctx.get("security_incident_count", 0)
        vuln["rollback_count"] = hist_ctx.get("rollback_count", 0)
        vuln["avg_downtime_minutes"] = hist_ctx.get("avg_downtime_minutes", 0)

    session["vulnerabilities"] = all_vulns
    ui.print_info(f"Ingestion complete — {len(all_vulns)} matched vulnerability/vulnerabilities.")
    return all_vulns


# ------------------------------------------------------------------ #
# NVD API queries                                                      #
# ------------------------------------------------------------------ #

def _query_nvd(sw_name: str, sw_version: str, cpe: str) -> list[dict]:
    """Query the NVD 2.0 API by CPE or keyword. Returns condensed CVE dicts."""
    headers = {}
    if cfg.NVD_API_KEY:
        headers["apiKey"] = cfg.NVD_API_KEY

    delay = _DELAY_WITH_KEY if cfg.NVD_API_KEY else _DELAY_WITHOUT_KEY

    params: dict = {"resultsPerPage": 20}
    if cpe:
        params["cpeName"] = cpe
    else:
        params["keywordSearch"] = f"{sw_name} {sw_version}"
        params["keywordExactMatch"] = ""

    try:
        time.sleep(delay)
        with ui.spinner(f"  Querying NVD for {sw_name} {sw_version}..."):
            resp = requests.get(
                NVD_API_BASE, params=params, headers=headers, timeout=30
            )

        if resp.status_code == 403:
            ui.print_info("  NVD rate limit hit — waiting 30s...")
            time.sleep(30)
            resp = requests.get(
                NVD_API_BASE, params=params, headers=headers, timeout=30
            )

        if not resp.ok:
            ui.print_info(f"  NVD API returned {resp.status_code} for {sw_name}")
            return []

        data = resp.json()
        return _condense_nvd_response(data)

    except requests.RequestException as e:
        ui.print_info(f"  NVD request failed for {sw_name}: {e}")
        return []


def _condense_nvd_response(data: dict) -> list[dict]:
    """Extract relevant fields from the NVD 2.0 JSON response."""
    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")

        descriptions = cve.get("descriptions", [])
        desc_en = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            "",
        )

        metrics = cve.get("metrics", {})
        cvss_score = 0.0
        severity = "unknown"

        for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(version_key, [])
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore", 0.0)
                severity = cvss_data.get("baseSeverity", "UNKNOWN").lower()
                break

        exploit_available = False
        for ref in cve.get("references", []):
            tags = ref.get("tags", [])
            if "Exploit" in tags:
                exploit_available = True
                break

        results.append({
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "severity": severity,
            "description": desc_en[:300],
            "exploit_available": exploit_available,
        })

    return results


# ------------------------------------------------------------------ #
# LLM triage                                                           #
# ------------------------------------------------------------------ #

def _triage_cves(
    llm: LLMClient,
    raw_cves: list[dict],
    sw_name: str,
    sw_version: str,
) -> list[dict]:
    """Use LLM to filter false positives and normalise CVE data."""
    messages = [{
        "role": "user",
        "content": (
            f"Software: {sw_name} version {sw_version}\n\n"
            f"Candidate CVEs from NVD:\n{json.dumps(raw_cves, indent=2)}\n\n"
            f"Filter to only genuine matches for this exact software and version."
        ),
    }]

    compact_cves = json.dumps(
        [{"cve_id": c.get("cve_id"), "cvss_score": c.get("cvss_score"),
          "severity": c.get("severity"), "description": c.get("description", "")[:200]}
         for c in raw_cves],
        indent=None,
    )
    messages[0]["content"] = (
        f"Software: {sw_name} version {sw_version}\n\n"
        f"Candidate CVEs:\n{compact_cves}\n\n"
        'Return a JSON object: {{"results": [...]}} with only genuine matches.'
    )

    raw = None
    MAX_ATTEMPTS = 2
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            with ui.spinner(f"  LLM triaging {len(raw_cves)} CVE(s){'  (retry)' if attempt > 1 else ''}..."):
                raw = llm.chat(messages, system=_TRIAGE_SYSTEM_PROMPT, ollama_json=True)
            logger.debug("LLM triage raw response for %s %s: %.300s", sw_name, sw_version, raw)
            triaged = parse_json_array_from_llm(raw)
            return [v for v in triaged if isinstance(v, dict) and v.get("cve_id")]
        except Exception as exc:
            logger.warning(
                "LLM triage attempt %d/%d failed for %s %s: %s  |  response preview: %.200s",
                attempt, MAX_ATTEMPTS, sw_name, sw_version, exc, repr(raw),
            )
            if attempt == MAX_ATTEMPTS:
                ui.print_info("  LLM triage failed — using raw NVD data directly.")
                return _fallback_normalize(raw_cves)


def _fallback_normalize(raw_cves: list[dict]) -> list[dict]:
    """If LLM triage fails, pass through raw CVEs with normalized keys."""
    out = []
    for cve in raw_cves:
        out.append({
            "cve_id": cve.get("cve_id", ""),
            "cvss_score": cve.get("cvss_score", 0.0),
            "severity": cve.get("severity", "unknown"),
            "description": cve.get("description", ""),
            "exploit_available": cve.get("exploit_available", False),
            "vendor_advisory": "",
        })
    return out


# ------------------------------------------------------------------ #
# Helpers                                                              #
# ------------------------------------------------------------------ #

def _load_inventory(path: str) -> dict:
    """Load and validate a system inventory YAML file."""
    data = _load_yaml(path)
    if not data:
        return {}

    systems = data.get("systems", [])
    if not systems:
        ui.print_error("Inventory file has no 'systems' key or it is empty.")
        return {}

    return data


def _load_yaml(path: str) -> dict:
    """Load a YAML file and return parsed dict, or empty dict on error."""
    p = Path(path)
    if not p.is_file():
        ui.print_error(f"File not found: {path}")
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception as e:
        ui.print_error(f"Failed to parse YAML: {e}")
        return {}


def _find_sibling_file(reference_path: str, filename: str) -> str | None:
    """Look for a sibling file in the same directory as reference_path."""
    sibling = Path(reference_path).parent / filename
    return str(sibling) if sibling.is_file() else None


def _dedupe_vulns(vulns: list[dict]) -> list[dict]:
    """Remove duplicate CVE+system pairs, keeping the first occurrence."""
    seen: set[tuple[str, str]] = set()
    out = []
    for v in vulns:
        key = (v.get("cve_id", ""), v.get("affected_system", ""))
        if key not in seen:
            seen.add(key)
            out.append(v)
    return out
