"""
Agent 2 — Risk Assessor

Scores each ingested vulnerability across five dimensions (cyber risk,
business impact, regulatory exposure, exploit likelihood, blast radius),
computes a composite score, and uses the LLM to produce a qualitative
risk narrative that can catch non-obvious context.
"""

import json
from aegis.utils.llm_client import LLMClient
from aegis.utils.llm_json import parse_json_array_from_llm
from aegis.utils import terminal_ui as ui

_CRITICALITY_WEIGHT = {
    "mission-critical": 10,
    "high": 7,
    "medium": 5,
    "low": 2,
}

_REGULATORY_WEIGHT = {
    "PCI-DSS": 3,
    "SOX": 2,
    "GDPR": 3,
    "HIPAA": 3,
    "SEC-17a-4": 2,
}

_DIMENSION_WEIGHTS = {
    "cyber_risk": 0.30,
    "business_impact": 0.25,
    "regulatory_exposure": 0.15,
    "exploit_likelihood": 0.20,
    "blast_radius": 0.10,
}

_SYSTEM_PROMPT = """You are a senior cybersecurity risk analyst reviewing vulnerability
assessment scores for an enterprise. You will receive a JSON array of scored
vulnerabilities, each with five dimension scores (1-10) and metadata.

Some entries may include "kev_listed": true, meaning the vulnerability appears
on the CISA Known Exploited Vulnerabilities catalog — it is confirmed to be
actively exploited in the wild. This MUST be reflected in a high
exploit_likelihood score (9-10) and prominently noted in the justification.

Entries also include "epss_score" (0.0-1.0), the EPSS probability that the CVE
will be exploited in the next 30 days, and "epss_percentile" (0.0-1.0). A score
above 0.5 means high predicted exploitation likelihood. Factor this into the
exploit_likelihood dimension — a high EPSS score should raise exploit_likelihood
even if the CVSS attack complexity seems low.

Your job:
1. Review each entry. If any score seems too high or too low given the context
   (system criticality, regulatory environment, dependency exposure, KEV status,
   EPSS score), adjust it and explain why.
2. Add a "justification" field with 2-3 sentences explaining the overall risk
   posture of this vulnerability in business terms a CISO would understand.
   If KEV-listed, explicitly state that this is an actively exploited vulnerability.
3. Return ONLY a JSON array of the adjusted entries. No explanation outside the
   JSON. No markdown fences.

Each object must have these keys:
{
  "cve_id": "CVE-...",
  "affected_system": "system-name",
  "scores": {
    "cyber_risk": 1-10,
    "business_impact": 1-10,
    "regulatory_exposure": 1-10,
    "exploit_likelihood": 1-10,
    "blast_radius": 1-10
  },
  "justification": "2-3 sentence risk narrative"
}"""


def run(session: dict) -> list[dict]:
    """
    Score all vulnerabilities in the session and produce a risk assessment.

    Reads:
        session["vulnerabilities"] — from ingester
        session["inventory"]       — system metadata
        session["dependency_map"]  — inter-system dependencies

    Writes:
        session["risk_assessment"] — scored and ranked vulnerability list
    """
    ui.agent_header("RISK ASSESSOR")

    vulns = session.get("vulnerabilities", [])
    if not vulns:
        ui.print_error("No vulnerabilities to assess. Run 'ingest' first.")
        return []

    inventory = session.get("inventory", {})
    dep_map = session.get("dependency_map", {})

    systems_by_name = {
        s["name"]: s for s in inventory.get("systems", [])
    }
    dependents = _build_dependents_index(dep_map)

    ui.print_info(f"Scoring {len(vulns)} vulnerability/vulnerabilities across 5 dimensions...")

    scored = []
    for vuln in vulns:
        sys_name = vuln.get("affected_system", "")
        sys_info = systems_by_name.get(sys_name, {})
        downstream = dependents.get(sys_name, [])

        scores = _compute_scores(vuln, sys_info, downstream)
        composite = _composite_score(scores)
        risk_tier = _tier_from_score(composite)

        scored.append({
            "cve_id": vuln.get("cve_id", ""),
            "affected_system": sys_name,
            "affected_software": vuln.get("affected_software", ""),
            "cvss_score": vuln.get("cvss_score", 0.0),
            "description": vuln.get("description", ""),
            "kev_listed": vuln.get("kev_listed", False),
            "kev_due_date": vuln.get("kev_due_date", ""),
            "kev_action": vuln.get("kev_action", ""),
            "epss_score": vuln.get("epss_score", 0.0),
            "epss_percentile": vuln.get("epss_percentile", 0.0),
            "scores": scores,
            "composite_score": round(composite, 1),
            "risk_tier": risk_tier,
            "justification": "",
        })

    scored.sort(key=lambda x: x["composite_score"], reverse=True)

    scored = _llm_enrich(scored, systems_by_name, dep_map)

    for entry in scored:
        entry["composite_score"] = round(
            _composite_score(entry["scores"]), 1
        )
        entry["risk_tier"] = _tier_from_score(entry["composite_score"])

    scored.sort(key=lambda x: x["composite_score"], reverse=True)

    session["risk_assessment"] = scored
    ui.print_info(f"Risk assessment complete — {len(scored)} item(s) scored and ranked.")
    return scored


# ------------------------------------------------------------------ #
# Deterministic scoring                                                #
# ------------------------------------------------------------------ #

def _compute_scores(
    vuln: dict,
    sys_info: dict,
    downstream: list[str],
) -> dict[str, int]:
    """Compute the five dimension scores from hard data."""
    cvss = vuln.get("cvss_score", 0.0)
    exploit_avail = vuln.get("exploit_available", False)
    kev_listed = vuln.get("kev_listed", False)

    cyber_risk = min(10, round(cvss))
    if exploit_avail:
        cyber_risk = min(10, cyber_risk + 1)
    if kev_listed:
        cyber_risk = min(10, max(cyber_risk, 9))

    crit = sys_info.get("criticality", "medium")
    users = sys_info.get("users_affected", 0)
    business_impact = _CRITICALITY_WEIGHT.get(crit, 5)
    if users > 10000:
        business_impact = min(10, business_impact + 2)
    elif users > 1000:
        business_impact = min(10, business_impact + 1)

    regs = sys_info.get("regulatory", [])
    reg_score = sum(_REGULATORY_WEIGHT.get(r, 1) for r in regs)
    regulatory_exposure = min(10, max(1, reg_score))

    epss = vuln.get("epss_score", 0.0)
    epss_based = min(10, round(epss * 10))

    exploit_likelihood = max(min(10, round(cvss * 0.8)), epss_based)
    if exploit_avail:
        exploit_likelihood = min(10, exploit_likelihood + 2)
    if kev_listed:
        exploit_likelihood = max(exploit_likelihood, 9)

    n_downstream = len(downstream)
    blast_radius = min(10, max(1, n_downstream * 3))
    if crit == "mission-critical":
        blast_radius = min(10, blast_radius + 2)

    return {
        "cyber_risk": cyber_risk,
        "business_impact": business_impact,
        "regulatory_exposure": regulatory_exposure,
        "exploit_likelihood": exploit_likelihood,
        "blast_radius": blast_radius,
    }


def _composite_score(scores: dict[str, int]) -> float:
    total = sum(
        scores.get(dim, 5) * weight
        for dim, weight in _DIMENSION_WEIGHTS.items()
    )
    return total


def _tier_from_score(score: float) -> str:
    if score >= 8.0:
        return "CRITICAL"
    if score >= 6.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


# ------------------------------------------------------------------ #
# Dependency graph helpers                                             #
# ------------------------------------------------------------------ #

def _build_dependents_index(dep_map: dict) -> dict[str, list[str]]:
    """Invert the dependency map: for each system, list who depends on it."""
    dependents: dict[str, list[str]] = {}
    for entry in dep_map.get("dependencies", []):
        system = entry.get("system", "")
        for dep in entry.get("depends_on", []):
            dependents.setdefault(dep, []).append(system)
    return dependents


# ------------------------------------------------------------------ #
# LLM enrichment                                                       #
# ------------------------------------------------------------------ #

def _llm_enrich(
    scored: list[dict],
    systems_by_name: dict,
    dep_map: dict,
) -> list[dict]:
    """Ask the LLM to review scores and add qualitative justifications."""
    if not scored:
        return scored

    context_entries = []
    for entry in scored:
        sys_info = systems_by_name.get(entry["affected_system"], {})
        ctx = {
            "cve_id": entry["cve_id"],
            "affected_system": entry["affected_system"],
            "affected_software": entry.get("affected_software", ""),
            "cvss_score": entry.get("cvss_score", 0),
            "description": entry.get("description", ""),
            "system_criticality": sys_info.get("criticality", "unknown"),
            "regulatory": sys_info.get("regulatory", []),
            "users_affected": sys_info.get("users_affected", 0),
            "kev_listed": entry.get("kev_listed", False),
            "kev_due_date": entry.get("kev_due_date", ""),
            "epss_score": entry.get("epss_score", 0.0),
            "epss_percentile": entry.get("epss_percentile", 0.0),
            "scores": entry["scores"],
        }
        context_entries.append(ctx)

    messages = [{
        "role": "user",
        "content": (
            f"Vulnerability assessments to review:\n"
            f"{json.dumps(context_entries, indent=2)}\n\n"
            f"Dependency map:\n"
            f"{json.dumps(dep_map.get('dependencies', []), indent=2)}\n\n"
            f"Review these scores, adjust if needed, and add justifications."
        ),
    }]

    llm = LLMClient()
    try:
        with ui.spinner("LLM reviewing risk assessments..."):
            raw = llm.chat(messages, system=_SYSTEM_PROMPT, ollama_json=True)
        enriched = parse_json_array_from_llm(raw)
        return _merge_llm_results(scored, enriched)
    except Exception:
        ui.print_info("LLM enrichment unavailable — using deterministic scores only.")
        for entry in scored:
            entry["justification"] = (
                f"{entry['risk_tier']} risk: CVSS {entry.get('cvss_score', 'N/A')} "
                f"on {entry['affected_system']} ({entry.get('affected_software', '')})."
            )
        return scored


def _merge_llm_results(
    original: list[dict],
    enriched: list[dict],
) -> list[dict]:
    """Merge LLM-adjusted scores and justifications back into the originals."""
    llm_by_key: dict[tuple[str, str], dict] = {}
    for item in enriched:
        if isinstance(item, dict):
            key = (item.get("cve_id", ""), item.get("affected_system", ""))
            llm_by_key[key] = item

    for entry in original:
        key = (entry["cve_id"], entry["affected_system"])
        llm_item = llm_by_key.get(key)
        if not llm_item:
            if not entry.get("justification"):
                entry["justification"] = (
                    f"{entry['risk_tier']} risk: CVSS {entry.get('cvss_score', 'N/A')} "
                    f"on {entry['affected_system']}."
                )
            continue

        llm_scores = llm_item.get("scores", {})
        if isinstance(llm_scores, dict):
            for dim in _DIMENSION_WEIGHTS:
                val = llm_scores.get(dim)
                if isinstance(val, (int, float)) and 1 <= val <= 10:
                    entry["scores"][dim] = int(val)

        justification = llm_item.get("justification", "")
        if justification:
            entry["justification"] = justification

    return original
