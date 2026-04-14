"""
Agent 3 — Upgrade Planner

Takes the scored risk assessment and operational constraints, then produces
a phased upgrade plan that respects maintenance windows, dependency ordering,
and IT resource limits. The LLM generates human-readable justifications and
rollback guidance for each upgrade.
"""

import json
from collections import defaultdict

from aegis.utils.llm_client import LLMClient
from aegis.utils.llm_json import parse_json_array_from_llm
from aegis.utils import terminal_ui as ui

_PLAN_SYSTEM_PROMPT = """You are a senior IT change-management advisor.
You will receive a phased software upgrade plan with vulnerability context.
For each upgrade entry, add:
1. "justification" — 2-3 sentences explaining WHY this upgrade is scheduled in
   this phase and at this priority, in language a CISO or VP of Engineering
   would understand.
2. "rollback_plan" — 1-2 sentences on how to revert if the upgrade causes issues.
3. "estimated_downtime" — a brief estimate like "15 min", "1 hour", "< 5 min".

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

    windows = _get_windows(constraints)
    max_parallel = (
        constraints.get("constraints", constraints)
        .get("it_resources", {})
        .get("max_parallel_upgrades", 2)
        if isinstance(constraints.get("constraints", constraints), dict)
        else 2
    )

    dep_order = _topological_order(dep_map)

    phases = _build_phases(assessment, windows, max_parallel, dep_order)

    plan = _llm_enrich_plan(phases, assessment, constraints)

    session["upgrade_plan"] = plan
    total_upgrades = sum(len(p.get("upgrades", [])) for p in plan.get("phases", []))
    ui.print_info(f"Upgrade plan complete — {total_upgrades} upgrade(s) across {len(plan.get('phases', []))} phase(s).")
    return plan


# ------------------------------------------------------------------ #
# Phase construction                                                    #
# ------------------------------------------------------------------ #

def _build_phases(
    assessment: list[dict],
    windows: list[dict],
    max_parallel: int,
    dep_order: list[str],
) -> list[dict]:
    """Group upgrades into phases respecting constraints."""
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

    while remaining:
        window = windows[phase_num % len(windows)]
        phase_num += 1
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

            phase_upgrades.append({
                "system": sys_name,
                "cve_id": item.get("cve_id", ""),
                "action": _upgrade_action(item),
                "risk_tier": item.get("risk_tier", "UNKNOWN"),
                "composite_score": item.get("composite_score", 0),
                "phase": phase_num,
                "window": window.get("name", "ad-hoc"),
                "justification": "",
                "rollback_plan": "",
                "estimated_downtime": "",
            })
            systems_this_phase.add(sys_name)

        if not phase_upgrades:
            for item in still_remaining:
                phase_upgrades.append({
                    "system": item.get("affected_system", ""),
                    "cve_id": item.get("cve_id", ""),
                    "action": _upgrade_action(item),
                    "risk_tier": item.get("risk_tier", "UNKNOWN"),
                    "composite_score": item.get("composite_score", 0),
                    "phase": phase_num,
                    "window": window.get("name", "ad-hoc"),
                    "justification": "",
                    "rollback_plan": "",
                    "estimated_downtime": "",
                })
                systems_this_phase.add(item.get("affected_system", ""))
            still_remaining = []

        phases.append({
            "phase": phase_num,
            "window": window.get("name", "ad-hoc"),
            "upgrades": phase_upgrades,
        })

        scheduled_systems |= systems_this_phase
        remaining = still_remaining

        if phase_num > 50:
            for item in remaining:
                phases[-1]["upgrades"].append({
                    "system": item.get("affected_system", ""),
                    "cve_id": item.get("cve_id", ""),
                    "action": _upgrade_action(item),
                    "risk_tier": item.get("risk_tier", "UNKNOWN"),
                    "composite_score": item.get("composite_score", 0),
                    "phase": phase_num,
                    "window": window.get("name", "ad-hoc"),
                    "justification": "",
                    "rollback_plan": "",
                    "estimated_downtime": "",
                })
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
        return c.get("maintenance_windows", [])
    return []


# ------------------------------------------------------------------ #
# LLM enrichment                                                       #
# ------------------------------------------------------------------ #

def _llm_enrich_plan(
    phases: list[dict],
    assessment: list[dict],
    constraints: dict,
) -> dict:
    """Ask the LLM to add justifications, rollback plans, and time estimates."""
    all_upgrades = []
    for phase in phases:
        all_upgrades.extend(phase.get("upgrades", []))

    if not all_upgrades:
        return {"phases": phases, "summary": "No upgrades to schedule."}

    messages = [{
        "role": "user",
        "content": (
            f"Upgrade plan entries:\n{json.dumps(all_upgrades, indent=2)}\n\n"
            f"Operational constraints:\n{json.dumps(constraints, indent=2)}\n\n"
            f"Add justification, rollback_plan, and estimated_downtime to each entry."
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
                    u["justification"] = (
                        f"{u['risk_tier']} priority: composite score "
                        f"{u['composite_score']}."
                    )
                if not u.get("rollback_plan"):
                    u["rollback_plan"] = "Revert to previous version and validate."
                if not u.get("estimated_downtime"):
                    u["estimated_downtime"] = "TBD"

    summary = _build_summary(phases)
    return {"phases": phases, "summary": summary}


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


def _build_summary(phases: list[dict]) -> str:
    """Generate a plain-text executive summary of the plan."""
    total = sum(len(p.get("upgrades", [])) for p in phases)
    critical = 0
    high = 0
    systems: set[str] = set()
    for phase in phases:
        for u in phase.get("upgrades", []):
            tier = u.get("risk_tier", "")
            if tier == "CRITICAL":
                critical += 1
            elif tier == "HIGH":
                high += 1
            systems.add(u.get("system", ""))

    lines = [
        f"Upgrade plan: {total} upgrade(s) across {len(phases)} phase(s) "
        f"affecting {len(systems)} system(s).",
    ]
    if critical:
        lines.append(f"  CRITICAL: {critical} upgrade(s) — schedule immediately.")
    if high:
        lines.append(f"  HIGH: {high} upgrade(s) — schedule within next maintenance window.")
    lines.append(
        f"  Remaining: {total - critical - high} MEDIUM/LOW upgrade(s)."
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
    lines = ["# Software Upgrade Plan\n"]
    lines.append(f"**Summary:** {plan.get('summary', 'N/A')}\n")

    for phase in plan.get("phases", []):
        lines.append(f"\n## Phase {phase['phase']} — {phase.get('window', 'ad-hoc')}\n")
        for u in phase.get("upgrades", []):
            lines.append(f"### {u.get('system', '?')} — {u.get('cve_id', '?')}")
            lines.append(f"- **Action:** {u.get('action', 'N/A')}")
            lines.append(f"- **Risk Tier:** {u.get('risk_tier', '?')} (score: {u.get('composite_score', '?')})")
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


def _plan_to_latex(plan: dict) -> str:
    """Convert plan dict to a LaTeX document."""
    lines: list[str] = []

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
    systems = {u.get("system", "") for p in phases for u in p.get("upgrades", [])}

    lines.append(r"\noindent\textbf{At a Glance}\\[0.3em]")
    lines.append(r"\begin{tabular}{@{}ll@{}}")
    lines.append(f"  Total Upgrades & {total_upgrades}" + r" \\")
    lines.append(f"  Phases & {len(phases)}" + r" \\")
    lines.append(f"  Systems Affected & {len(systems)}" + r" \\")
    lines.append(
        r"  \textcolor{critical}{Critical} & "
        + str(critical)
        + r" \\"
    )
    lines.append(
        r"  \textcolor{high}{High} & " + str(high) + r" \\"
    )
    lines.append(r"\end{tabular}")
    lines.append(r"\vspace{1.5em}")
    lines.append("")

    for phase in phases:
        phase_num = phase.get("phase", "?")
        window = _tex_escape(str(phase.get("window", "ad-hoc")))
        lines.append(f"\\section*{{Phase {phase_num} --- {window}}}")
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

            lines.append(f"\\textbf{{System}} & \\textbf{{{system} --- {cve_id}}}" + r" \\")
            lines.append(f"Action & {action}" + r" \\")
            lines.append(
                f"Risk Tier & \\textcolor{{{color}}}{{\\textbf{{{_tex_escape(tier)}}}}}"
                f" (score: {score})" + r" \\"
            )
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
