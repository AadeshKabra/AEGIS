"""
Orchestrator — routes user input to the correct blue-team agent or action.

Interface (contractual):
    route(user_input: str, session: dict) -> str
"""

import os
from aegis.utils.llm_client import LLMClient
from aegis.utils import terminal_ui as ui
from aegis.agents import ingester, risk_assessor, upgrade_planner

_llm: LLMClient | None = None

_HELP_TEXT = """[bold white]AEGIS — Upgrade Prioritization Agent[/bold white]

  [bold bright_magenta]pipeline[/bold bright_magenta] [dim]<inventory.yaml>[/dim]  Full auto: ingest → assess → plan
  [bright_cyan]ingest[/bright_cyan] [dim]<inventory.yaml>[/dim]    Load inventory + pull CVEs from NVD
  [bright_yellow]assess[/bright_yellow]                     Score vulnerabilities across risk dimensions
  [bright_green]plan[/bright_green]                       Generate a ranked upgrade schedule
  [bright_white]report[/bright_white]                     Display the full upgrade plan report
  [white]export[/white] [dim]<file>[/dim]              Export plan as JSON, LaTeX (.tex), or Markdown
  [white]status[/white]                     Show current session state
  [white]help[/white]                       Show this message
  [white]exit[/white] / [white]quit[/white]              End the session

Or just talk naturally — AEGIS understands plain English and can answer
questions about your vulnerabilities, risk scores, and upgrade plan.
"""

_SYSTEM_PROMPT = (
    "You are AEGIS, an AI-powered software upgrade prioritization advisor. "
    "You help enterprise security teams understand vulnerabilities, assess risk, "
    "and plan software upgrades. Be concise, technical, and direct. "
    "When the user asks about vulnerabilities or the upgrade plan, refer to "
    "the session context provided."
)


def _get_llm() -> LLMClient:
    global _llm
    if _llm is None:
        _llm = LLMClient()
    return _llm


def _classify_intent(text: str) -> str:
    """Keyword-based intent classification."""
    t = text.lower().strip()
    first = t.split()[0] if t else ""

    if first in ("pipeline", "auto") or "full pipeline" in t:
        return "pipeline"
    if first in ("ingest", "load", "scan") or any(k in t for k in ["load inventory", "pull cves", "import"]):
        return "ingest"
    if first in ("assess", "score", "evaluate") or any(k in t for k in ["risk score", "risk assess", "evaluate risk"]):
        return "assess"
    if first == "plan" or any(k in t for k in ["upgrade plan", "generate plan", "schedule upgrades"]):
        return "plan"
    if first == "report" or any(k in t for k in ["show report", "show plan", "display plan", "view report"]):
        return "report"
    if first == "export" or "export plan" in t:
        return "export"
    if first in ("status", "state") or any(k in t for k in ["show status", "what do we have", "session state"]):
        return "status"
    if t in ("help", "?", "commands", "what can you do"):
        return "help"
    if t in ("exit", "quit", "bye", "q"):
        return "exit"
    return "chat"


def route(user_input: str, session: dict) -> str:
    """Route user input to the appropriate agent or action."""
    intent = _classify_intent(user_input)

    if intent == "help":
        from rich.console import Console
        Console().print(_HELP_TEXT)
        return ""

    if intent == "exit":
        return "__EXIT__"

    if intent == "pipeline":
        return _handle_pipeline(user_input, session)

    if intent == "ingest":
        return _handle_ingest(user_input, session)

    if intent == "assess":
        return _handle_assess(session)

    if intent == "plan":
        return _handle_plan(session)

    if intent == "report":
        return _handle_report(session)

    if intent == "export":
        return _handle_export(user_input, session)

    if intent == "status":
        return _build_status(session)

    return _chat_response(user_input, session)


# ------------------------------------------------------------------ #
# Command handlers                                                     #
# ------------------------------------------------------------------ #

def _handle_pipeline(user_input: str, session: dict) -> str:
    """Run the full pipeline: ingest → assess → plan."""
    ui.console.print("\n[bold bright_magenta]═══ AEGIS PIPELINE ═══[/bold bright_magenta]\n")

    path = _extract_path(user_input)
    if not path:
        return "Usage: pipeline <inventory.yaml>"

    # Step 1: Ingest
    ui.console.print("[bold bright_magenta][1/3][/bold bright_magenta] Ingesting vulnerabilities...")
    vulns = ingester.run(path, session)
    if not vulns:
        return "Pipeline aborted — no vulnerabilities matched."
    for v in vulns:
        ui.print_vulnerability(v)

    # Step 2: Assess
    ui.console.print(f"\n[bold bright_magenta][2/3][/bold bright_magenta] Assessing risk...")
    assessment = risk_assessor.run(session)
    if not assessment:
        return "Pipeline aborted — risk assessment returned no results."
    ui.print_risk_matrix(assessment)

    # Step 3: Plan
    ui.console.print(f"\n[bold bright_magenta][3/3][/bold bright_magenta] Generating upgrade plan...")
    plan = upgrade_planner.run(session)
    if not plan or not plan.get("phases"):
        return "Pipeline aborted — planner returned no phases."
    ui.print_upgrade_plan(plan)

    return "\n[Pipeline complete] Type 'report' to review or 'export <file>' to save."


def _handle_ingest(user_input: str, session: dict) -> str:
    """Load inventory and pull CVEs."""
    path = _extract_path(user_input)
    if not path:
        return "Usage: ingest <inventory.yaml>"

    vulns = ingester.run(path, session)
    if vulns:
        for v in vulns:
            ui.print_vulnerability(v)
        return (
            f"Ingestion complete — {len(vulns)} vulnerability/vulnerabilities matched. "
            f"Type 'assess' to score them."
        )
    return "Ingestion complete — no vulnerabilities matched."


def _handle_assess(session: dict) -> str:
    """Score vulnerabilities across risk dimensions."""
    if not session.get("vulnerabilities"):
        return "No vulnerabilities to assess. Run 'ingest <inventory.yaml>' first."

    assessment = risk_assessor.run(session)
    if assessment:
        ui.print_risk_matrix(assessment)
        return (
            f"Assessment complete — {len(assessment)} item(s) scored. "
            f"Type 'plan' to generate the upgrade schedule."
        )
    return "Assessment returned no results."


def _handle_plan(session: dict) -> str:
    """Generate the ranked upgrade schedule."""
    if not session.get("risk_assessment"):
        return "No risk assessment data. Run 'assess' first."

    plan = upgrade_planner.run(session)
    if plan and plan.get("phases"):
        ui.print_upgrade_plan(plan)
        return (
            f"Plan generated — {sum(len(p['upgrades']) for p in plan['phases'])} "
            f"upgrade(s) across {len(plan['phases'])} phase(s). "
            f"Type 'report' for details or 'export <file>' to save."
        )
    return "Planner returned no phases."


def _handle_report(session: dict) -> str:
    """Display the full upgrade plan report."""
    plan = session.get("upgrade_plan")
    if not plan or not plan.get("phases"):
        return "No upgrade plan yet. Run the pipeline or 'plan' first."
    ui.print_full_report(session)
    return ""


def _handle_export(user_input: str, session: dict) -> str:
    """Export plan to file."""
    plan = session.get("upgrade_plan")
    if not plan or not plan.get("phases"):
        return "No upgrade plan to export. Run 'plan' first."

    words = user_input.split()
    path = None
    for w in words:
        if w.endswith((".json", ".md", ".markdown", ".tex")):
            path = w
            break

    if not path:
        parts = [w for w in words if w not in ("export", "plan")]
        path = parts[0] if parts else "upgrade_plan.tex"

    if path.endswith(".tex"):
        fmt = "latex"
    elif path.endswith((".md", ".markdown")):
        fmt = "markdown"
    else:
        fmt = "json"
    upgrade_planner.export_plan(plan, path, fmt)
    return ""


# ------------------------------------------------------------------ #
# Helpers                                                              #
# ------------------------------------------------------------------ #

def _extract_path(user_input: str) -> str | None:
    """Extract a file path from user input."""
    words = user_input.split()
    for w in words:
        if w.endswith((".yaml", ".yml", ".json")):
            if os.path.isfile(w):
                return os.path.abspath(w)
    for w in words[1:]:
        if os.path.isfile(w):
            return os.path.abspath(w)
    return None


def _build_status(session: dict) -> str:
    lines = []
    inv = session.get("inventory", {})
    systems = inv.get("systems", [])
    lines.append(f"Systems loaded:     {len(systems)}")
    lines.append(f"Vulnerabilities:    {len(session.get('vulnerabilities', []))}")
    lines.append(f"Risk assessments:   {len(session.get('risk_assessment', []))}")

    plan = session.get("upgrade_plan", {})
    phases = plan.get("phases", [])
    total_upgrades = sum(len(p.get("upgrades", [])) for p in phases)
    lines.append(f"Upgrade phases:     {len(phases)}")
    lines.append(f"Total upgrades:     {total_upgrades}")
    lines.append(f"Chat history turns: {len(session.get('history', []))}")

    if session.get("vulnerabilities"):
        lines.append("\nTop Vulnerabilities:")
        for v in session["vulnerabilities"][:5]:
            lines.append(
                f"  [{v.get('severity', '?').upper()}] {v.get('cve_id', '?')} — "
                f"{v.get('affected_system', '?')} ({v.get('affected_software', '?')})"
            )

    if session.get("risk_assessment"):
        lines.append("\nTop Risks:")
        for r in session["risk_assessment"][:5]:
            lines.append(
                f"  [{r.get('risk_tier', '?')}] {r.get('cve_id', '?')} — "
                f"score {r.get('composite_score', '?')} on {r.get('affected_system', '?')}"
            )

    return "\n".join(lines)


def _build_session_context(session: dict) -> str:
    """Build context string from session state for the LLM."""
    parts = []

    if session.get("vulnerabilities"):
        parts.append(f"\n## Vulnerabilities ({len(session['vulnerabilities'])})")
        for v in session["vulnerabilities"][:10]:
            parts.append(
                f"- [{v.get('severity', '?').upper()}] {v.get('cve_id', '?')} in "
                f"{v.get('affected_system', '?')} ({v.get('affected_software', '?')}): "
                f"{v.get('description', '')[:100]}"
            )

    if session.get("risk_assessment"):
        parts.append(f"\n## Risk Assessment ({len(session['risk_assessment'])})")
        for r in session["risk_assessment"][:10]:
            parts.append(
                f"- [{r.get('risk_tier', '?')}] {r.get('cve_id', '?')} on "
                f"{r.get('affected_system', '?')} — composite: {r.get('composite_score', '?')}"
            )

    plan = session.get("upgrade_plan", {})
    if plan.get("phases"):
        parts.append(f"\n## Upgrade Plan")
        parts.append(plan.get("summary", ""))

    return "\n".join(parts)


def _chat_response(user_input: str, session: dict) -> str:
    """Pass unrecognised input to the LLM for a conversational response."""
    llm = _get_llm()
    context = _build_session_context(session)

    session.setdefault("history", [])
    session["history"].append({"role": "user", "content": user_input})

    messages = session["history"][-10:]

    try:
        with ui.spinner("Thinking..."):
            response = llm.chat(messages, system=_SYSTEM_PROMPT + "\n\n" + context)
    except RuntimeError as e:
        return f"LLM error: {e}"

    session["history"].append({"role": "assistant", "content": response})
    return response
