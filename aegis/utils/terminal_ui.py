"""
Rich-based terminal output helpers for AEGIS.

All agents import from this module for consistent, styled output.
"""

from contextlib import contextmanager
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from rich import box
from rich.spinner import Spinner
from rich.live import Live

console = Console()

_AGENT_COLORS = {
    "INGESTER":        "bright_cyan",
    "RISK ASSESSOR":   "bright_yellow",
    "UPGRADE PLANNER": "bright_green",
    "AEGIS":           "bright_blue",
}

_BANNER = r"""
  █████╗ ███████╗ ██████╗ ██╗███████╗
 ██╔══██╗██╔════╝██╔════╝ ██║██╔════╝
 ███████║█████╗  ██║  ███╗██║███████╗
 ██╔══██║██╔══╝  ██║   ██║██║╚════██║
 ██║  ██║███████╗╚██████╔╝██║███████║
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝╚══════╝
"""


def print_banner() -> None:
    console.print(Text(_BANNER, style="bold bright_blue"))
    console.print(
        Panel(
            "[bold white]Software Upgrade Prioritization Agent[/bold white]\n"
            "[dim]AI-powered vulnerability assessment and upgrade planning[/dim]",
            border_style="bright_blue",
            expand=False,
        )
    )
    console.print()


def agent_header(name: str) -> None:
    color = _AGENT_COLORS.get(name.upper(), "white")
    console.print(
        Panel(
            f"[bold {color}][ {name.upper()} ][/bold {color}]",
            border_style=color,
            expand=False,
            padding=(0, 2),
        )
    )


def stream_output(text: str) -> None:
    for line in text.splitlines():
        console.print(f"  [dim]│[/dim] {line}")


# ------------------------------------------------------------------ #
# Vulnerability display                                                #
# ------------------------------------------------------------------ #

def print_vulnerability(vuln: dict) -> None:
    """Print a single matched vulnerability in a formatted panel."""
    severity = vuln.get("severity", "UNKNOWN").upper()
    color = _severity_color(severity)

    exploit_tag = " [bold red][EXPLOIT EXISTS][/bold red]" if vuln.get("exploit_available") else ""
    content = (
        f"[{color}]{severity}[/{color}]  "
        f"[bold]{vuln.get('cve_id', 'Unknown')}[/bold]{exploit_tag}\n"
        f"[dim]System:[/dim]   {vuln.get('affected_system', 'unknown')}\n"
        f"[dim]Software:[/dim] {vuln.get('affected_software', 'unknown')}\n"
        f"[dim]CVSS:[/dim]     {vuln.get('cvss_score', '?')}\n"
        f"[dim]Info:[/dim]     {vuln.get('description', '')[:120]}"
    )
    console.print(Panel(content, border_style=color.split()[-1], expand=False))


# ------------------------------------------------------------------ #
# Risk matrix display                                                  #
# ------------------------------------------------------------------ #

def print_risk_matrix(assessment: list[dict]) -> None:
    """Print the risk assessment as a table."""
    table = Table(
        show_header=True,
        header_style="bold bright_yellow",
        box=box.SIMPLE_HEAVY,
        expand=False,
    )
    table.add_column("Tier", width=10)
    table.add_column("Score", width=6)
    table.add_column("CVE", style="bold white")
    table.add_column("System", style="bright_cyan")
    table.add_column("CR", width=3, justify="center")
    table.add_column("BI", width=3, justify="center")
    table.add_column("RE", width=3, justify="center")
    table.add_column("EL", width=3, justify="center")
    table.add_column("BR", width=3, justify="center")

    for item in assessment:
        tier = item.get("risk_tier", "?")
        tier_color = _tier_color(tier)
        scores = item.get("scores", {})
        table.add_row(
            f"[{tier_color}]{tier}[/{tier_color}]",
            str(item.get("composite_score", "?")),
            item.get("cve_id", "?"),
            item.get("affected_system", "?"),
            str(scores.get("cyber_risk", "?")),
            str(scores.get("business_impact", "?")),
            str(scores.get("regulatory_exposure", "?")),
            str(scores.get("exploit_likelihood", "?")),
            str(scores.get("blast_radius", "?")),
        )

    console.print()
    console.print("[dim]CR=Cyber Risk  BI=Business Impact  RE=Regulatory Exposure  EL=Exploit Likelihood  BR=Blast Radius[/dim]")
    console.print(table)


# ------------------------------------------------------------------ #
# Upgrade plan display                                                 #
# ------------------------------------------------------------------ #

def print_upgrade_plan(plan: dict) -> None:
    """Print the phased upgrade plan."""
    summary = plan.get("summary", "")
    if summary:
        console.print(Panel(
            f"[bold white]{summary}[/bold white]",
            border_style="bright_green",
            title="[bold]Plan Summary[/bold]",
            expand=False,
        ))

    for phase in plan.get("phases", []):
        phase_num = phase.get("phase", "?")
        window = phase.get("window", "ad-hoc")
        upgrades = phase.get("upgrades", [])

        console.print(
            f"\n[bold bright_green]── Phase {phase_num} — {window} "
            f"({len(upgrades)} upgrade(s)) ──[/bold bright_green]"
        )

        table = Table(box=box.SIMPLE, expand=False, padding=(0, 1))
        table.add_column("Tier", width=10)
        table.add_column("System", style="bright_cyan")
        table.add_column("Action", style="white")
        table.add_column("Downtime", style="dim", width=12)

        for u in upgrades:
            tier = u.get("risk_tier", "?")
            tier_color = _tier_color(tier)
            table.add_row(
                f"[{tier_color}]{tier}[/{tier_color}]",
                u.get("system", "?"),
                u.get("action", "?"),
                u.get("estimated_downtime", "TBD"),
            )

        console.print(table)


def print_full_report(session: dict) -> None:
    """Render a comprehensive upgrade prioritization report."""
    from datetime import datetime

    vulns = session.get("vulnerabilities", [])
    assessment = session.get("risk_assessment", [])
    plan = session.get("upgrade_plan", {})
    inventory = session.get("inventory", {})

    # Header
    console.print()
    console.print(Panel(
        "[bold bright_white]AEGIS UPGRADE PRIORITIZATION REPORT[/bold bright_white]",
        border_style="bright_blue",
        expand=True,
        padding=(0, 2),
    ))

    console.print(f"\n  [bold bright_blue]── OVERVIEW ───────────────────────────────[/bold bright_blue]")
    console.print(f"  [dim]Date:[/dim]           {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    console.print(f"  [dim]Systems:[/dim]        {len(inventory.get('systems', []))}")
    console.print(f"  [dim]Vulnerabilities:[/dim] {len(vulns)}")

    # Risk summary
    if assessment:
        console.print(f"\n  [bold bright_blue]── RISK ASSESSMENT ({len(assessment)}) ────────────[/bold bright_blue]")
        print_risk_matrix(assessment)

    # Upgrade plan
    if plan.get("phases"):
        console.print(f"\n  [bold bright_blue]── UPGRADE PLAN ───────────────────────────[/bold bright_blue]")
        print_upgrade_plan(plan)

        # Justifications
        console.print(f"\n  [bold bright_blue]── JUSTIFICATIONS ─────────────────────────[/bold bright_blue]")
        for phase in plan.get("phases", []):
            for u in phase.get("upgrades", []):
                console.print(
                    f"\n  [bold]{u.get('system', '?')} — {u.get('cve_id', '?')}[/bold]"
                )
                console.print(f"  [dim]Justification:[/dim] {u.get('justification', 'N/A')}")
                console.print(f"  [dim]Rollback:[/dim]      {u.get('rollback_plan', 'N/A')}")

    console.print()
    console.print(Panel(
        "[dim]AEGIS — AI-Enabled Governance for Infrastructure Security[/dim]",
        border_style="dim blue",
        expand=True,
    ))
    console.print()


# ------------------------------------------------------------------ #
# Standard helpers                                                     #
# ------------------------------------------------------------------ #

@contextmanager
def spinner(message: str):
    with Live(
        Spinner("dots", text=f"[dim]{message}[/dim]"),
        console=console,
        refresh_per_second=10,
        transient=True,
    ):
        yield


def print_error(msg: str) -> None:
    console.print(Panel(f"[bold red]{msg}[/bold red]", border_style="red", expand=False))


def print_success(msg: str) -> None:
    console.print(Panel(f"[bold green]{msg}[/bold green]", border_style="green", expand=False))


def print_info(msg: str) -> None:
    console.print(f"[dim cyan]→[/dim cyan] {msg}")


# ------------------------------------------------------------------ #
# Color helpers                                                        #
# ------------------------------------------------------------------ #

def _severity_color(severity: str) -> str:
    return {
        "CRITICAL": "bold red",
        "HIGH":     "red",
        "MEDIUM":   "yellow",
        "LOW":      "green",
        "INFO":     "dim",
    }.get(severity, "white")


def _tier_color(tier: str) -> str:
    return {
        "CRITICAL": "bold red",
        "HIGH":     "red",
        "MEDIUM":   "yellow",
        "LOW":      "green",
    }.get(tier, "white")
