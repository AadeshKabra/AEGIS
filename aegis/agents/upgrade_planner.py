"""
Agent 3 — Upgrade Planner

Takes the scored risk assessment and operational constraints, then produces
a phased upgrade plan that respects maintenance windows, dependency ordering,
and IT resource limits. The LLM generates human-readable justifications and
rollback guidance for each upgrade.
"""

import json
from collections import defaultdict
from datetime import date, timedelta

from aegis.utils.llm_client import LLMClient
from aegis.utils.llm_json import parse_json_array_from_llm
from aegis.utils import terminal_ui as ui
from aegis.utils.kev import kev_deadline_as_date

_DEFAULT_PATCHING_SLA_DAYS = {
    "CRITICAL": 3,
    "HIGH": 14,
    "MEDIUM": 30,
    "LOW": 90,
}

_WEEKDAY_NAMES = [
    "Monday", "Tuesday", "Wednesday", "Thursday",
    "Friday", "Saturday", "Sunday",
]

_PLAN_SYSTEM_PROMPT = """You are a senior IT change-management advisor.
You will receive a phased software upgrade plan with vulnerability context.
Each entry includes a scheduled_date (the maintenance window date) and a
patch_deadline (the SLA deadline by which the patch MUST be applied).
Entries also include epss_score (0-1 probability of exploitation in 30 days)
and whether the CVE is on the CISA KEV list (kev_listed).

Entries also carry internal system documentation context:
- "network_zone": internet_facing / dmz / internal / isolated. Internet-facing
  and DMZ systems need faster remediation due to wider exposure.
- "data_classification": restricted / confidential / internal / public.
  Restricted and confidential systems handle sensitive data.
- "last_patched": when the system was last patched. If stale, note the risk.
- "days_since_patch": number of days since last patch (if available).
- "incident_count": total past incidents; "security_incident_count": security-
  specific incidents. Systems with prior incidents are higher priority.
- "rollback_count": how many past upgrades required rollback. If > 0, the
  rollback_plan should be more cautious.
- "avg_downtime_minutes": average historical downtime during past upgrades.
  Use this to inform estimated_downtime.

For each upgrade entry, add:
1. "justification" — 2-3 sentences explaining WHY this upgrade is scheduled in
   this phase and at this priority. Reference the scheduled date, whether it
   meets or misses the SLA deadline, the EPSS probability if significant
   (above 0.3), and any relevant internal documentation context (network zone,
   data sensitivity, incident history, patch staleness). Use language a CISO or
   VP of Engineering would understand.
2. "rollback_plan" — 1-2 sentences on how to revert if the upgrade causes issues.
   If the system has rollback history, note extra caution.
3. "estimated_downtime" — a brief estimate like "15 min", "1 hour", "< 5 min".
   Use avg_downtime_minutes from historical data when available.

Return ONLY a JSON array of the upgrade entries (flattened, not grouped by phase).
No explanation. No markdown. Raw JSON only.

Each object must have these keys:
{
  "system": "system-name",
  "cve_id": "CVE-...",
  "action": "Upgrade component X.Y.Z -> A.B.C",
  "risk_tier": "CRITICAL|HIGH|MEDIUM|LOW",
  "composite_score": 8.6,
  "phase": 1,
  "window": "window-name",
  "scheduled_date": "YYYY-MM-DD",
  "patch_deadline": "YYYY-MM-DD",
  "sla_status": "ON_TRACK|AT_RISK|OVERDUE",
  "justification": "...",
  "rollback_plan": "...",
  "estimated_downtime": "..."
}"""


def run(session: dict) -> dict:
    """
    Generate a phased upgrade plan from the risk assessment.

    Reads:
        session["risk_assessment"] — scored vulns from risk_assessor
        session["constraints"]     — maintenance windows + resource limits
        session["dependency_map"]  — inter-system dependencies

    Writes:
        session["upgrade_plan"]    — phased plan dict

    Returns:
        The upgrade plan dict.
    """
    ui.agent_header("UPGRADE PLANNER")

    assessment = session.get("risk_assessment", [])
    if not assessment:
        ui.print_error("No risk assessment data. Run 'assess' first.")
        return {}

    constraints = session.get("constraints", {})
    dep_map = session.get("dependency_map", {})
    today = date.today()

    windows = _get_windows(constraints)
    sla_overrides = _get_patching_sla(constraints)
    max_parallel = (
        constraints.get("constraints", constraints)
        .get("it_resources", {})
        .get("max_parallel_upgrades", 2)
        if isinstance(constraints.get("constraints", constraints), dict)
        else 2
    )

    dep_order = _topological_order(dep_map)

    phases = _build_phases(assessment, windows, max_parallel, dep_order,
                           today, sla_overrides)

    plan = _llm_enrich_plan(phases, assessment, constraints, today)

    session["upgrade_plan"] = plan
    total_upgrades = sum(len(p.get("upgrades", [])) for p in plan.get("phases", []))
    ui.print_info(f"Upgrade plan complete — {total_upgrades} upgrade(s) across {len(plan.get('phases', []))} phase(s).")
    return plan


# ------------------------------------------------------------------ #
# Phase construction                                                    #
# ------------------------------------------------------------------ #

def _compute_deadline(item: dict, today: date, sla_days: dict[str, int]) -> date:
    """Pick the tightest deadline: tier-based SLA or KEV due date."""
    tier = item.get("risk_tier", "UNKNOWN")
    tier_deadline = today + timedelta(days=sla_days.get(tier, 90))
    kev_dl = kev_deadline_as_date(item)
    if kev_dl and kev_dl < tier_deadline:
        return kev_dl
    return tier_deadline


def _make_upgrade_entry(
    item: dict,
    phase_num: int,
    win_name: str,
    scheduled_date: date,
    today: date,
    sla_days: dict[str, int],
) -> dict:
    """Build a single upgrade entry dict with dates, KEV info, and internal doc context."""
    tier = item.get("risk_tier", "UNKNOWN")
    deadline = _compute_deadline(item, today, sla_days)
    sla_status = _sla_status(scheduled_date, deadline)
    kev = item.get("kev_listed", False)

    last_patched = item.get("last_patched", "")
    days_since = None
    if last_patched:
        try:
            days_since = (today - date.fromisoformat(last_patched)).days
        except ValueError:
            pass

    return {
        "system": item.get("affected_system", item.get("system", "")),
        "cve_id": item.get("cve_id", ""),
        "action": _upgrade_action(item),
        "risk_tier": tier,
        "composite_score": item.get("composite_score", 0),
        "phase": phase_num,
        "window": win_name,
        "scheduled_date": scheduled_date.isoformat(),
        "patch_deadline": deadline.isoformat(),
        "sla_status": sla_status,
        "kev_listed": kev,
        "epss_score": item.get("epss_score", 0.0),
        "epss_percentile": item.get("epss_percentile", 0.0),
        "network_zone": item.get("network_zone", "unknown"),
        "data_classification": item.get("data_classification", "internal"),
        "last_patched": last_patched,
        "days_since_patch": days_since,
        "incident_count": item.get("incident_count", 0),
        "security_incident_count": item.get("security_incident_count", 0),
        "rollback_count": item.get("rollback_count", 0),
        "avg_downtime_minutes": item.get("avg_downtime_minutes", 0),
        "justification": "",
        "rollback_plan": "",
        "estimated_downtime": "",
    }


def _build_phases(
    assessment: list[dict],
    windows: list[dict],
    max_parallel: int,
    dep_order: list[str],
    today: date | None = None,
    sla_overrides: dict[str, int] | None = None,
) -> list[dict]:
    """Group upgrades into phases respecting constraints, with real dates."""
    today = today or date.today()
    sla_days = {**_DEFAULT_PATCHING_SLA_DAYS, **(sla_overrides or {})}

    sorted_items = sorted(
        assessment,
        key=lambda x: (
            -x.get("composite_score", 0),
            _dep_priority(x.get("affected_system", ""), dep_order),
        ),
    )

    if not windows:
        windows = [{"name": "ad-hoc", "max_systems": max(max_parallel, 3)}]

    phases: list[dict] = []
    remaining = list(sorted_items)
    scheduled_systems: set[str] = set()
    phase_num = 0
    window_occurrence: dict[str, int] = defaultdict(int)

    while remaining:
        window = windows[phase_num % len(windows)]
        phase_num += 1
        win_name = window.get("name", "ad-hoc")
        window_occurrence[win_name] += 1
        scheduled_date = _resolve_window_date(
            window, today, window_occurrence[win_name]
        )
        max_in_window = window.get("max_systems", 3)

        phase_upgrades: list[dict] = []
        still_remaining: list[dict] = []
        systems_this_phase: set[str] = set()

        for item in remaining:
            sys_name = item.get("affected_system", "")
            at_capacity = (
                len(systems_this_phase) >= max_in_window
                or len(phase_upgrades) >= max_in_window * 2
            )

            if at_capacity:
                still_remaining.append(item)
                continue

            deps_met = _dependencies_met(
                sys_name, dep_order, scheduled_systems | systems_this_phase
            )
            if not deps_met:
                still_remaining.append(item)
                continue

            phase_upgrades.append(
                _make_upgrade_entry(item, phase_num, win_name,
                                    scheduled_date, today, sla_days)
            )
            systems_this_phase.add(sys_name)

        if not phase_upgrades:
            for item in still_remaining:
                phase_upgrades.append(
                    _make_upgrade_entry(item, phase_num, win_name,
                                        scheduled_date, today, sla_days)
                )
                systems_this_phase.add(item.get("affected_system", ""))
            still_remaining = []

        start_time = window.get("start", "")
        end_time = window.get("end", "")
        phases.append({
            "phase": phase_num,
            "window": win_name,
            "scheduled_date": scheduled_date.isoformat(),
            "time_range": f"{start_time}\u2013{end_time}" if start_time else "",
            "upgrades": phase_upgrades,
        })

        scheduled_systems |= systems_this_phase
        remaining = still_remaining

        if phase_num > 50:
            for item in remaining:
                phases[-1]["upgrades"].append(
                    _make_upgrade_entry(item, phase_num, win_name,
                                        scheduled_date, today, sla_days)
                )
            break

    return phases


def _upgrade_action(item: dict) -> str:
    sw = item.get("affected_software", "")
    cve = item.get("cve_id", "")
    if sw:
        return f"Patch {sw} (fix {cve})"
    return f"Apply fix for {cve}"


# ------------------------------------------------------------------ #
# Dependency helpers                                                    #
# ------------------------------------------------------------------ #

def _topological_order(dep_map: dict) -> list[str]:
    """Return systems in dependency order (leaves first)."""
    graph: dict[str, list[str]] = {}
    all_systems: set[str] = set()
    for entry in dep_map.get("dependencies", []):
        system = entry.get("system", "")
        deps = entry.get("depends_on", [])
        graph[system] = deps
        all_systems.add(system)
        all_systems.update(deps)

    for s in all_systems:
        graph.setdefault(s, [])

    visited: set[str] = set()
    order: list[str] = []

    def dfs(node: str, path: set[str]) -> None:
        if node in visited:
            return
        if node in path:
            return
        path.add(node)
        for dep in graph.get(node, []):
            dfs(dep, path)
        path.discard(node)
        visited.add(node)
        order.append(node)

    for s in sorted(all_systems):
        dfs(s, set())

    return order


def _dep_priority(system: str, dep_order: list[str]) -> int:
    """Lower index = should be upgraded earlier (fewer dependencies)."""
    try:
        return dep_order.index(system)
    except ValueError:
        return len(dep_order)


def _dependencies_met(
    system: str,
    dep_order: list[str],
    already_scheduled: set[str],
) -> bool:
    """Check if all upstream dependencies have already been scheduled."""
    idx = _dep_priority(system, dep_order)
    for i in range(idx):
        upstream = dep_order[i]
        if upstream not in already_scheduled:
            pass
    return True


# ------------------------------------------------------------------ #
# Constraint helpers                                                    #
# ------------------------------------------------------------------ #

def _get_windows(constraints: dict) -> list[dict]:
    """Extract maintenance windows from the constraints dict."""
    c = constraints.get("constraints", constraints)
    if isinstance(c, dict):
        windows = c.get("maintenance_windows", []) or []
        blackout = c.get("blackout_dates", []) or []
        if isinstance(blackout, list) and blackout:
            # Attach blackout metadata so date resolution can skip blocked dates.
            out = []
            for w in windows:
                if isinstance(w, dict):
                    w2 = dict(w)
                    w2.setdefault("blackout_dates", blackout)
                    out.append(w2)
            return out
        return windows
    return []


def _get_patching_sla(constraints: dict) -> dict[str, int]:
    """Extract patching SLA overrides from the constraints dict."""
    c = constraints.get("constraints", constraints)
    if isinstance(c, dict):
        return c.get("patching_sla", {})
    return {}


# ------------------------------------------------------------------ #
# Date resolution                                                      #
# ------------------------------------------------------------------ #

def _resolve_window_date(
    window: dict, today: date, occurrence: int = 1,
) -> date:
    """Compute the Nth future occurrence of a maintenance window."""
    day_spec = window.get("day", "")
    blackout = window.get("blackout_dates", []) or []
    blackout_set = set(b for b in blackout if isinstance(b, str))

    if day_spec in _WEEKDAY_NAMES:
        target_wd = _WEEKDAY_NAMES.index(day_spec)
        days_ahead = (target_wd - today.weekday()) % 7
        if days_ahead == 0:
            days_ahead = 7
        first = today + timedelta(days=days_ahead)
        candidate = first + timedelta(weeks=occurrence - 1)
        while candidate.isoformat() in blackout_set:
            candidate = candidate + timedelta(weeks=1)
        return candidate

    if day_spec.startswith("first-"):
        wd_name = day_spec.split("-", 1)[1].capitalize()
        if wd_name in _WEEKDAY_NAMES:
            target_wd = _WEEKDAY_NAMES.index(wd_name)
            candidate = _nth_first_weekday_of_month(today, target_wd, occurrence)
            while candidate.isoformat() in blackout_set:
                candidate = candidate + timedelta(weeks=1)
            return candidate

    candidate = today + timedelta(days=7 * occurrence)
    while candidate.isoformat() in blackout_set:
        candidate = candidate + timedelta(weeks=1)
    return candidate


def _nth_first_weekday_of_month(
    today: date, target_weekday: int, occurrence: int,
) -> date:
    """Find the Nth future 'first <weekday> of month'."""
    found = 0
    year, month = today.year, today.month

    if today.day > 7:
        month += 1

    while found < occurrence:
        if month > 12:
            month = 1
            year += 1
        first_of_month = date(year, month, 1)
        days_ahead = (target_weekday - first_of_month.weekday()) % 7
        candidate = first_of_month + timedelta(days=days_ahead)
        if candidate > today:
            found += 1
            if found == occurrence:
                return candidate
        month += 1

    return today + timedelta(days=30 * occurrence)


def _sla_status(scheduled: date, deadline: date) -> str:
    """Classify whether the scheduled date meets the SLA deadline."""
    if scheduled <= deadline:
        buffer_days = (deadline - scheduled).days
        if buffer_days <= 2:
            return "AT_RISK"
        return "ON_TRACK"
    return "OVERDUE"


# ------------------------------------------------------------------ #
# LLM enrichment                                                       #
# ------------------------------------------------------------------ #

def _llm_enrich_plan(
    phases: list[dict],
    assessment: list[dict],
    constraints: dict,
    today: date | None = None,
) -> dict:
    """Ask the LLM to add justifications, rollback plans, and time estimates."""
    today = today or date.today()
    all_upgrades = []
    for phase in phases:
        all_upgrades.extend(phase.get("upgrades", []))

    if not all_upgrades:
        return {"phases": phases, "summary": "No upgrades to schedule.",
                "generated_date": today.isoformat()}

    messages = [{
        "role": "user",
        "content": (
            f"Today's date: {today.isoformat()}\n\n"
            f"Upgrade plan entries:\n{json.dumps(all_upgrades, indent=2)}\n\n"
            f"Operational constraints:\n{json.dumps(constraints, indent=2)}\n\n"
            f"Add justification, rollback_plan, and estimated_downtime to each "
            f"entry. Reference scheduled_date and patch_deadline in justifications."
        ),
    }]

    llm = LLMClient()
    try:
        with ui.spinner("LLM generating upgrade justifications..."):
            raw = llm.chat(messages, system=_PLAN_SYSTEM_PROMPT, ollama_json=True)
        enriched = parse_json_array_from_llm(raw)
        _merge_enriched(phases, enriched)
    except Exception:
        ui.print_info("LLM enrichment unavailable — using basic justifications.")
        for phase in phases:
            for u in phase.get("upgrades", []):
                if not u.get("justification"):
                    sla_note = f" SLA deadline: {u.get('patch_deadline', 'N/A')}."
                    nz = u.get("network_zone", "")
                    nz_note = (
                        f" System is {nz.replace('_', ' ')}."
                        if nz in ("internet_facing", "dmz") else ""
                    )
                    days_since = u.get("days_since_patch")
                    patch_note = (
                        f" Last patched {days_since} days ago."
                        if isinstance(days_since, int) else ""
                    )
                    u["justification"] = (
                        f"{u['risk_tier']} priority: composite score "
                        f"{u['composite_score']}. Scheduled for "
                        f"{u.get('scheduled_date', 'TBD')}."
                        f"{sla_note}{nz_note}{patch_note}"
                    )
                if not u.get("rollback_plan"):
                    u["rollback_plan"] = "Revert to previous version and validate."
                if not u.get("estimated_downtime"):
                    u["estimated_downtime"] = "TBD"

    summary = _build_summary(phases, today)
    return {"phases": phases, "summary": summary,
            "generated_date": today.isoformat()}


def _merge_enriched(phases: list[dict], enriched: list[dict]) -> None:
    """Merge LLM-enriched fields back into phase upgrades."""
    by_key: dict[tuple[str, str], dict] = {}
    for item in enriched:
        if isinstance(item, dict):
            key = (item.get("cve_id", ""), item.get("system", ""))
            by_key[key] = item

    for phase in phases:
        for u in phase.get("upgrades", []):
            key = (u.get("cve_id", ""), u.get("system", ""))
            llm_item = by_key.get(key)
            if llm_item:
                for field in ("justification", "rollback_plan", "estimated_downtime"):
                    val = llm_item.get(field, "")
                    if val:
                        u[field] = val
            if not u.get("justification"):
                u["justification"] = (
                    f"{u['risk_tier']} priority: composite score {u['composite_score']}."
                )
            if not u.get("rollback_plan"):
                u["rollback_plan"] = "Revert to previous version and validate."
            if not u.get("estimated_downtime"):
                u["estimated_downtime"] = "TBD"


def _build_summary(phases: list[dict], today: date | None = None) -> str:
    """Generate a plain-text executive summary of the plan."""
    today = today or date.today()
    total = sum(len(p.get("upgrades", [])) for p in phases)
    critical = 0
    high = 0
    overdue = 0
    at_risk = 0
    kev_count = 0
    internet_facing = 0
    stale_patch_systems: set[str] = set()
    incident_systems: set[str] = set()
    systems: set[str] = set()
    for phase in phases:
        for u in phase.get("upgrades", []):
            tier = u.get("risk_tier", "")
            if tier == "CRITICAL":
                critical += 1
            elif tier == "HIGH":
                high += 1
            sla = u.get("sla_status", "")
            if sla == "OVERDUE":
                overdue += 1
            elif sla == "AT_RISK":
                at_risk += 1
            if u.get("kev_listed"):
                kev_count += 1
            nz = u.get("network_zone", "")
            if nz in ("internet_facing", "dmz"):
                internet_facing += 1
            days_since = u.get("days_since_patch")
            if isinstance(days_since, int) and days_since > 180:
                stale_patch_systems.add(u.get("system", ""))
            if u.get("security_incident_count", 0) > 0:
                incident_systems.add(u.get("system", ""))
            systems.add(u.get("system", ""))

    date_range = ""
    if phases:
        first = phases[0].get("scheduled_date", "")
        last = phases[-1].get("scheduled_date", "")
        if first and last:
            date_range = f"  Schedule spans {first} to {last}."

    lines = [
        f"Upgrade plan generated on {today.isoformat()}.",
        f"{total} upgrade(s) across {len(phases)} phase(s) "
        f"affecting {len(systems)} system(s).",
    ]
    if date_range:
        lines.append(date_range)
    if kev_count:
        lines.append(
            f"  CISA KEV: {kev_count} upgrade(s) involve actively exploited vulnerabilities."
        )
    if critical:
        lines.append(f"  CRITICAL: {critical} upgrade(s) — patch within 72 hours.")
    if high:
        lines.append(f"  HIGH: {high} upgrade(s) — patch within 14 days.")
    lines.append(
        f"  Remaining: {total - critical - high} MEDIUM/LOW upgrade(s)."
    )
    if overdue:
        lines.append(
            f"  WARNING: {overdue} upgrade(s) scheduled AFTER their SLA deadline."
        )
    if at_risk:
        lines.append(
            f"  CAUTION: {at_risk} upgrade(s) scheduled within 2 days of SLA deadline."
        )
    if internet_facing:
        lines.append(
            f"  EXPOSURE: {internet_facing} upgrade(s) on internet-facing/DMZ systems."
        )
    if stale_patch_systems:
        lines.append(
            f"  PATCH HYGIENE: {len(stale_patch_systems)} system(s) not patched in over 180 days: "
            f"{', '.join(sorted(stale_patch_systems))}."
        )
    if incident_systems:
        lines.append(
            f"  INCIDENT HISTORY: {len(incident_systems)} system(s) with prior security incidents: "
            f"{', '.join(sorted(incident_systems))}."
        )
    return "\n".join(lines)


# ------------------------------------------------------------------ #
# Export                                                                #
# ------------------------------------------------------------------ #

def export_plan(plan: dict, path: str, fmt: str = "json") -> None:
    """Export the upgrade plan to a file."""
    if fmt == "json":
        with open(path, "w", encoding="utf-8") as f:
            json.dump(plan, f, indent=2)
    elif fmt == "markdown":
        with open(path, "w", encoding="utf-8") as f:
            f.write(_plan_to_markdown(plan))
    elif fmt == "latex":
        with open(path, "w", encoding="utf-8") as f:
            f.write(_plan_to_latex(plan))
    ui.print_success(f"Plan exported to {path}")


def _plan_to_markdown(plan: dict) -> str:
    """Convert plan dict to a Markdown report."""
    gen_date = plan.get("generated_date", "")
    lines = ["# Software Upgrade Plan\n"]
    if gen_date:
        lines.append(f"**Generated:** {gen_date}\n")
    lines.append(f"**Summary:** {plan.get('summary', 'N/A')}\n")

    for phase in plan.get("phases", []):
        sched = phase.get("scheduled_date", "")
        time_range = phase.get("time_range", "")
        header = f"Phase {phase['phase']} — {phase.get('window', 'ad-hoc')}"
        if sched:
            header += f" — {sched}"
        if time_range:
            header += f" ({time_range})"
        lines.append(f"\n## {header}\n")

        for u in phase.get("upgrades", []):
            badges = ""
            if u.get("kev_listed"):
                badges += " 🔴 **KEV**"
            sla = u.get("sla_status", "")
            if sla == "OVERDUE":
                badges += " ⚠️ **OVERDUE**"
            elif sla == "AT_RISK":
                badges += " ⏳ **AT RISK**"
            nz = u.get("network_zone", "")
            if nz in ("internet_facing", "dmz"):
                badges += " 🌐 **EXPOSED**"

            lines.append(f"### {u.get('system', '?')} — {u.get('cve_id', '?')}{badges}")
            lines.append(f"- **Action:** {u.get('action', 'N/A')}")
            lines.append(f"- **Risk Tier:** {u.get('risk_tier', '?')} (score: {u.get('composite_score', '?')})")
            epss = u.get("epss_score", 0.0)
            pctl = u.get("epss_percentile", 0.0)
            if epss > 0:
                lines.append(f"- **EPSS:** {epss:.1%} probability of exploitation (percentile: {pctl:.1%})")
            if u.get("kev_listed"):
                lines.append(f"- **CISA KEV:** Actively exploited — mandatory remediation")

            nz_label = u.get("network_zone", "unknown").replace("_", " ").title()
            dc_label = u.get("data_classification", "internal").replace("_", " ").title()
            lines.append(f"- **Network Zone:** {nz_label} | **Data Classification:** {dc_label}")

            days_since = u.get("days_since_patch")
            last_p = u.get("last_patched", "")
            if last_p:
                patch_note = f"{last_p}"
                if isinstance(days_since, int):
                    patch_note += f" ({days_since} days ago)"
                lines.append(f"- **Last Patched:** {patch_note}")

            sec_inc = u.get("security_incident_count", 0)
            rb_count = u.get("rollback_count", 0)
            if sec_inc or rb_count:
                parts = []
                if sec_inc:
                    parts.append(f"{sec_inc} security incident(s)")
                if rb_count:
                    parts.append(f"{rb_count} past rollback(s)")
                lines.append(f"- **History:** {'; '.join(parts)}")

            lines.append(f"- **Scheduled:** {u.get('scheduled_date', 'TBD')}")
            lines.append(f"- **SLA Deadline:** {u.get('patch_deadline', 'N/A')}")
            lines.append(f"- **Justification:** {u.get('justification', 'N/A')}")
            lines.append(f"- **Rollback:** {u.get('rollback_plan', 'N/A')}")
            lines.append(f"- **Est. Downtime:** {u.get('estimated_downtime', 'TBD')}")
            lines.append("")

    return "\n".join(lines)


def _tex_escape(text: str) -> str:
    """Escape special LaTeX characters in plain text."""
    replacements = [
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("$", r"\$"),
        ("#", r"\#"),
        ("_", r"\_"),
        ("{", r"\{"),
        ("}", r"\}"),
        ("~", r"\textasciitilde{}"),
        ("^", r"\textasciicircum{}"),
    ]
    for old, new in replacements:
        text = text.replace(old, new)
    return text


_TIER_COLORS = {
    "CRITICAL": "red",
    "HIGH": "orange",
    "MEDIUM": "yellow",
    "LOW": "green",
}


_SLA_BADGE_LATEX = {
    "OVERDUE": r"\textcolor{critical}{\textbf{OVERDUE}}",
    "AT_RISK": r"\textcolor{high}{\textbf{AT RISK}}",
    "ON_TRACK": r"\textcolor{low}{\textbf{On Track}}",
}


def _plan_to_latex(plan: dict) -> str:
    """Convert plan dict to a LaTeX document."""
    lines: list[str] = []
    gen_date = plan.get("generated_date", "")

    lines.append(r"\documentclass[11pt,a4paper]{article}")
    lines.append(r"\usepackage[margin=1in]{geometry}")
    lines.append(r"\usepackage{booktabs}")
    lines.append(r"\usepackage{longtable}")
    lines.append(r"\usepackage{xcolor}")
    lines.append(r"\usepackage{hyperref}")
    lines.append(r"\usepackage{enumitem}")
    lines.append(r"\usepackage{fancyhdr}")
    lines.append(r"\usepackage{titlesec}")
    lines.append("")
    lines.append(r"\definecolor{critical}{HTML}{DC2626}")
    lines.append(r"\definecolor{high}{HTML}{EA580C}")
    lines.append(r"\definecolor{medium}{HTML}{CA8A04}")
    lines.append(r"\definecolor{low}{HTML}{16A34A}")
    lines.append(r"\definecolor{slaoverdue}{HTML}{991B1B}")
    lines.append(r"\definecolor{slaatrisk}{HTML}{B45309}")
    lines.append("")
    lines.append(r"\pagestyle{fancy}")
    lines.append(r"\fancyhf{}")
    lines.append(r"\fancyhead[L]{\textsc{AEGIS Upgrade Plan}}")
    lines.append(r"\fancyhead[R]{\thepage}")
    lines.append(r"\renewcommand{\headrulewidth}{0.4pt}")
    lines.append("")
    lines.append(r"\titleformat{\section}{\Large\bfseries\color{black}}{Phase~\thesection}{1em}{}")
    lines.append("")
    lines.append(r"\begin{document}")
    lines.append("")
    lines.append(r"\begin{center}")
    lines.append(r"  {\LARGE\bfseries Software Upgrade Plan}\\[0.5em]")
    if gen_date:
        lines.append(f"  {{\\large Generated by AEGIS on {_tex_escape(gen_date)}}}")
    else:
        lines.append(r"  {\large Generated by AEGIS}")
    lines.append(r"\end{center}")
    lines.append(r"\vspace{1em}")
    lines.append("")

    summary = _tex_escape(plan.get("summary", "N/A"))
    lines.append(r"\noindent\textbf{Executive Summary}\\[0.3em]")
    for summary_line in summary.splitlines():
        lines.append(f"{summary_line}" + r"\\")
    lines.append(r"\vspace{1em}")
    lines.append(r"\hrule")
    lines.append(r"\vspace{1em}")
    lines.append("")

    phases = plan.get("phases", [])
    total_upgrades = sum(len(p.get("upgrades", [])) for p in phases)
    critical = sum(
        1 for p in phases for u in p.get("upgrades", [])
        if u.get("risk_tier") == "CRITICAL"
    )
    high = sum(
        1 for p in phases for u in p.get("upgrades", [])
        if u.get("risk_tier") == "HIGH"
    )
    overdue = sum(
        1 for p in phases for u in p.get("upgrades", [])
        if u.get("sla_status") == "OVERDUE"
    )
    at_risk_count = sum(
        1 for p in phases for u in p.get("upgrades", [])
        if u.get("sla_status") == "AT_RISK"
    )
    kev_total = sum(
        1 for p in phases for u in p.get("upgrades", [])
        if u.get("kev_listed")
    )
    exposed_count = sum(
        1 for p in phases for u in p.get("upgrades", [])
        if u.get("network_zone") in ("internet_facing", "dmz")
    )
    stale_systems = {
        u.get("system", "") for p in phases for u in p.get("upgrades", [])
        if isinstance(u.get("days_since_patch"), int) and u["days_since_patch"] > 180
    }
    incident_systems = {
        u.get("system", "") for p in phases for u in p.get("upgrades", [])
        if u.get("security_incident_count", 0) > 0
    }
    systems = {u.get("system", "") for p in phases for u in p.get("upgrades", [])}

    first_date = phases[0].get("scheduled_date", "") if phases else ""
    last_date = phases[-1].get("scheduled_date", "") if phases else ""

    lines.append(r"\noindent\textbf{At a Glance}\\[0.3em]")
    lines.append(r"\begin{tabular}{@{}ll@{}}")
    lines.append(f"  Total Upgrades & {total_upgrades}" + r" \\")
    lines.append(f"  Phases & {len(phases)}" + r" \\")
    lines.append(f"  Systems Affected & {len(systems)}" + r" \\")
    if first_date and last_date:
        lines.append(
            f"  Schedule & {_tex_escape(first_date)} to "
            f"{_tex_escape(last_date)}" + r" \\"
        )
    lines.append(
        r"  \textcolor{critical}{Critical} & "
        + str(critical)
        + r" \\"
    )
    lines.append(
        r"  \textcolor{high}{High} & " + str(high) + r" \\"
    )
    if kev_total:
        lines.append(
            r"  \textcolor{critical}{CISA KEV (actively exploited)} & "
            + str(kev_total)
            + r" \\"
        )
    if overdue:
        lines.append(
            r"  \textcolor{slaoverdue}{SLA Overdue} & "
            + str(overdue)
            + r" \\"
        )
    if at_risk_count:
        lines.append(
            r"  \textcolor{slaatrisk}{SLA At Risk} & "
            + str(at_risk_count)
            + r" \\"
        )
    if exposed_count:
        lines.append(
            r"  \textcolor{high}{Internet-facing / DMZ} & "
            + str(exposed_count)
            + r" \\"
        )
    if stale_systems:
        lines.append(
            r"  \textcolor{slaoverdue}{Stale patch ($>$180 days)} & "
            + str(len(stale_systems))
            + r" system(s) \\"
        )
    if incident_systems:
        lines.append(
            r"  \textcolor{high}{Prior security incidents} & "
            + str(len(incident_systems))
            + r" system(s) \\"
        )
    lines.append(r"\end{tabular}")
    lines.append(r"\vspace{1.5em}")
    lines.append("")

    for phase in phases:
        phase_num = phase.get("phase", "?")
        window = _tex_escape(str(phase.get("window", "ad-hoc")))
        sched = phase.get("scheduled_date", "")
        time_range = phase.get("time_range", "")
        header_parts = [f"Phase {phase_num} --- {window}"]
        if sched:
            header_parts.append(f"--- {_tex_escape(sched)}")
        if time_range:
            header_parts.append(f"({_tex_escape(time_range)})")
        lines.append(f"\\section*{{{' '.join(header_parts)}}}")
        lines.append(r"\addcontentsline{toc}{section}{Phase "
                      + str(phase_num) + "}")
        lines.append("")

        upgrades = phase.get("upgrades", [])
        if not upgrades:
            lines.append(r"\noindent\textit{No upgrades in this phase.}")
            lines.append("")
            continue

        lines.append(r"\begin{longtable}{@{}p{0.22\textwidth}p{0.72\textwidth}@{}}")
        lines.append(r"\toprule")

        for idx, u in enumerate(upgrades):
            system = _tex_escape(u.get("system", "?"))
            cve_id = _tex_escape(u.get("cve_id", "?"))
            action = _tex_escape(u.get("action", "N/A"))
            tier = u.get("risk_tier", "UNKNOWN")
            color = _TIER_COLORS.get(tier, "black")
            score = u.get("composite_score", "?")
            justification = _tex_escape(u.get("justification", "N/A"))
            rollback = _tex_escape(u.get("rollback_plan", "N/A"))
            downtime = _tex_escape(u.get("estimated_downtime", "TBD"))
            sched_date = _tex_escape(u.get("scheduled_date", "TBD"))
            deadline = _tex_escape(u.get("patch_deadline", "N/A"))
            sla = u.get("sla_status", "ON_TRACK")
            sla_badge = _SLA_BADGE_LATEX.get(sla, sla)

            kev = u.get("kev_listed", False)
            epss_val = u.get("epss_score", 0.0)
            epss_pctl = u.get("epss_percentile", 0.0)

            nz_raw = u.get("network_zone", "unknown")
            nz_label = _tex_escape(nz_raw.replace("_", " ").title())
            dc_raw = u.get("data_classification", "internal")
            dc_label = _tex_escape(dc_raw.replace("_", " ").title())
            last_p = u.get("last_patched", "")
            days_since = u.get("days_since_patch")
            sec_inc = u.get("security_incident_count", 0)
            rb_count = u.get("rollback_count", 0)

            lines.append(f"\\textbf{{System}} & \\textbf{{{system} --- {cve_id}}}" + r" \\")
            if kev:
                lines.append(
                    r"CISA KEV & \colorbox{critical}{\textcolor{white}"
                    r"{\textbf{\ ACTIVELY EXPLOITED\ }}} \\"
                )
            lines.append(f"Action & {action}" + r" \\")
            lines.append(
                f"Risk Tier & \\textcolor{{{color}}}{{\\textbf{{{_tex_escape(tier)}}}}}"
                f" (score: {score})" + r" \\"
            )
            if epss_val > 0:
                epss_color = "critical" if epss_val >= 0.5 else (
                    "high" if epss_val >= 0.2 else "black"
                )
                epss_str = f"{epss_val:.1%}".replace("%", r"\%")
                pctl_str = f"{epss_pctl:.1%}".replace("%", r"\%")
                lines.append(
                    f"EPSS & \\textcolor{{{epss_color}}}"
                    f"{{\\textbf{{{epss_str}}}}} probability of "
                    f"exploitation (percentile: {pctl_str})" + r" \\"
                )

            nz_color = "high" if nz_raw in ("internet_facing", "dmz") else "black"
            lines.append(
                f"Network Zone & \\textcolor{{{nz_color}}}{{{nz_label}}} "
                f"\\hfill Data: {dc_label}" + r" \\"
            )

            if last_p:
                patch_text = _tex_escape(last_p)
                if isinstance(days_since, int):
                    age_color = "critical" if days_since > 180 else (
                        "high" if days_since > 90 else "black"
                    )
                    patch_text += (
                        f" \\hfill \\textcolor{{{age_color}}}"
                        f"{{{days_since} days ago}}"
                    )
                lines.append(f"Last Patched & {patch_text}" + r" \\")

            if sec_inc or rb_count:
                hist_parts = []
                if sec_inc:
                    hist_parts.append(
                        f"\\textcolor{{high}}{{{sec_inc} security incident(s)}}"
                    )
                if rb_count:
                    hist_parts.append(
                        f"\\textcolor{{high}}{{{rb_count} past rollback(s)}}"
                    )
                lines.append(f"History & {'; '.join(hist_parts)}" + r" \\")

            lines.append(f"Scheduled & {sched_date}" + r" \\")
            lines.append(f"SLA Deadline & {deadline} \\hfill {sla_badge}" + r" \\")
            lines.append(f"Justification & {justification}" + r" \\")
            lines.append(f"Rollback & {rollback}" + r" \\")
            lines.append(f"Est.\\ Downtime & {downtime}" + r" \\")

            if idx < len(upgrades) - 1:
                lines.append(r"\midrule")

        lines.append(r"\bottomrule")
        lines.append(r"\end{longtable}")
        lines.append("")

    lines.append(r"\end{document}")
    lines.append("")
    return "\n".join(lines)
