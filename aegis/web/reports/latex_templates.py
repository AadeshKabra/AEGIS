from __future__ import annotations

from datetime import datetime
import json
import re


def _tex_escape(text: str) -> str:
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


def _safe_verbatim(text: str, *, limit: int = 25000) -> str:
    """
    Return text safe to include inside a LaTeX verbatim block.

    - `verbatim` can't contain a literal `\\end{verbatim}` line, so we neutralize it.
    - We also strip NUL bytes and cap length to keep PDFs usable.
    """
    if not text:
        return ""
    t = text.replace("\x00", "")
    t = t[:limit]
    t = t.replace(r"\end{verbatim}", r"\textbackslash end{verbatim}")
    return t


def _tool_summary_lines(name: str, raw: dict) -> list[str]:
    stdout = str(raw.get("stdout", "") or "")
    stderr = str(raw.get("stderr", "") or "")
    note = str(raw.get("note", "") or "")
    findings_count = int(raw.get("findings_count", 0) or 0)
    combined = "\n".join([s for s in [stdout, stderr] if s])
    lower = combined.lower()

    lines: list[str] = []
    if name == "trivy":
        sev = {}
        m = re.search(
            r"UNKNOWN:\s*(\d+),\s*LOW:\s*(\d+),\s*MEDIUM:\s*(\d+),\s*HIGH:\s*(\d+),\s*CRITICAL:\s*(\d+)",
            combined,
        )
        if m:
            sev = {
                "low": int(m.group(2)),
                "medium": int(m.group(3)),
                "high": int(m.group(4)),
                "critical": int(m.group(5)),
            }
        highest = "critical" if sev.get("critical") else "high" if sev.get("high") else "medium" if sev.get("medium") else "low"
        lines.append(
            f"Trivy reviewed the target filesystem and dependency manifests and reported {findings_count or 'no'} total issue(s)."
        )
        if findings_count:
            lines.append(
                f"The strongest signal was in dependency exposure, with the highest observed severity at {highest.upper()}."
            )
            lines.append(
                "Recommended action: prioritize package upgrades for the affected libraries first, then re-run the scan to confirm the vulnerable versions are gone."
            )
        else:
            lines.append("No actionable dependency or filesystem findings were surfaced in this run.")

    elif name == "semgrep":
        rules = []
        for line in combined.splitlines():
            if "python." in line or "javascript." in line or "generic." in line:
                rules.append(line.strip())
        lines.append(
            f"Semgrep performed static analysis on the codebase and reported {findings_count or 'no'} code finding(s)."
        )
        if findings_count:
            if "subprocess" in lower or "command injection" in lower:
                lines.append("The results indicate potentially unsafe command execution paths, which can become command-injection issues if user input reaches shell execution.")
            if "xss" in lower or "html" in lower:
                lines.append("The scan also suggests user-controlled content may be rendered without sufficient output encoding in at least one path.")
            lines.append(
                "Recommended action: review the flagged files first, validate whether user input reaches dangerous sinks, and add input validation or safer APIs where needed."
            )
        else:
            lines.append("No meaningful static-analysis findings were captured in this run.")

    elif name == "snyk":
        lines.append(
            f"Snyk evaluated the dependency manifests it could resolve in the target project and reported {findings_count or 'no'} package issue(s)."
        )
        vuln_names: list[str] = []
        try:
            parsed = json.loads(stdout or "{}")
            vulns = parsed.get("vulnerabilities")
            if isinstance(vulns, list):
                for item in vulns[:3]:
                    pkg = item.get("packageName") or item.get("package")
                    if pkg:
                        vuln_names.append(str(pkg))
        except Exception:
            pass
        if vuln_names:
            lines.append(f"The strongest dependency signals were associated with: {', '.join(vuln_names)}.")
        if "failed to get dependencies" in lower:
            lines.append("This run did not fully resolve all dependency trees, so the results may be incomplete until the project manifests and lockfiles are in a cleaner state.")
        elif findings_count:
            lines.append(
                "Recommended action: update the vulnerable direct dependencies first and regenerate lockfiles so transitive dependency exposure is reduced as well."
            )
        elif note:
            lines.append(f"Run note: {note}.")

    return lines


def tool_findings_summary_to_latex(*, session: dict) -> str:
    tool_results = session.get("tool_results", {}) or {}
    if not isinstance(tool_results, dict) or not tool_results:
        return ""

    parts: list[str] = []
    parts.append(r"\section*{Tool Findings Summary}")
    parts.append(r"\noindent AEGIS included the following scanner runs as supporting technical evidence for the report.")
    parts.append("")

    used_any = False
    for tool in ("trivy", "semgrep", "snyk"):
        raw = tool_results.get(tool) or {}
        if not isinstance(raw, dict):
            continue
        summary_lines = _tool_summary_lines(tool, raw)
        if not summary_lines:
            continue
        used_any = True
        title = "Snyk" if tool == "snyk" else tool.title()
        parts.append(rf"\subsection*{{{_tex_escape(title)}}}")
        parts.append(r"\begin{itemize}")
        for line in summary_lines:
            parts.append(rf"\item {_tex_escape(line)}")
        parts.append(r"\end{itemize}")
        parts.append("")

    return ("\n".join(parts).strip() + "\n") if used_any else ""


def tool_outputs_to_latex(*, session: dict) -> str:
    """
    Build a LaTeX section containing tool outputs (Trivy/Semgrep) from session.tool_results.

    Returns a fragment intended to be injected before \\end{document}.
    """
    tool_results = session.get("tool_results", {}) or {}
    if not isinstance(tool_results, dict) or not tool_results:
        return ""

    def _one(name: str) -> str:
        raw = tool_results.get(name) or {}
        if not isinstance(raw, dict):
            return ""
        stdout = str(raw.get("stdout", "") or "")
        stderr = str(raw.get("stderr", "") or "")
        note = str(raw.get("note", "") or "")
        ok = raw.get("ok", None)
        exit_code = raw.get("exit_code", None)

        combined = "\n".join([s for s in [stdout, stderr] if s])
        combined = _safe_verbatim(combined, limit=25000)
        if not combined:
            combined = "(no output captured)"

        meta_bits: list[str] = []
        if isinstance(ok, bool):
            meta_bits.append("ok" if ok else "failed")
        if isinstance(exit_code, int) or (isinstance(exit_code, str) and str(exit_code).isdigit()):
            meta_bits.append(f"exit={exit_code}")
        if note:
            meta_bits.append(f"note={note}")
        meta = ", ".join(meta_bits) if meta_bits else "run metadata unavailable"

        return "\n".join(
            [
                rf"\subsection*{{{_tex_escape(name.title())}}}",
                rf"\noindent\textit{{{_tex_escape(meta)}}}\\[0.3em]",
                r"\begin{verbatim}",
                combined,
                r"\end{verbatim}",
                "",
            ]
        )

    parts: list[str] = []
    parts.append(r"\clearpage")
    parts.append(r"\section*{Tool Outputs}")
    parts.append(r"\noindent The following sections contain raw outputs captured during the scan.")
    parts.append("")

    for tool in ("trivy", "semgrep", "snyk"):
        frag = _one(tool)
        if frag:
            parts.append(frag)

    return "\n".join(parts).strip() + "\n"


def vulnerabilities_to_latex(*, session: dict) -> str:
    """
    Build a LaTeX vulnerability/risk report from a session dict.

    This complements the existing upgrade-plan LaTeX in `upgrade_planner._plan_to_latex`.
    """
    inventory = session.get("inventory", {}) or {}
    systems = inventory.get("systems", []) or []
    vulns = session.get("vulnerabilities", []) or []
    assessment = session.get("risk_assessment", []) or []

    rows = sorted(
        (a for a in assessment if isinstance(a, dict)),
        key=lambda x: float(x.get("composite_score", 0) or 0),
        reverse=True,
    )

    lines: list[str] = []
    lines.append(r"\documentclass[11pt,a4paper]{article}")
    lines.append(r"\usepackage[margin=1in]{geometry}")
    lines.append(r"\usepackage{booktabs}")
    lines.append(r"\usepackage{longtable}")
    lines.append(r"\usepackage{xcolor}")
    lines.append(r"\usepackage{hyperref}")
    lines.append(r"\usepackage{fancyhdr}")
    lines.append("")
    lines.append(r"\definecolor{critical}{HTML}{DC2626}")
    lines.append(r"\definecolor{high}{HTML}{EA580C}")
    lines.append(r"\definecolor{medium}{HTML}{CA8A04}")
    lines.append(r"\definecolor{low}{HTML}{16A34A}")
    lines.append("")
    lines.append(r"\pagestyle{fancy}")
    lines.append(r"\fancyhf{}")
    lines.append(r"\fancyhead[L]{\textsc{AEGIS Vulnerability Report}}")
    lines.append(r"\fancyhead[R]{\thepage}")
    lines.append(r"\renewcommand{\headrulewidth}{0.4pt}")
    lines.append("")
    lines.append(r"\begin{document}")
    lines.append(r"\begin{center}")
    lines.append(r"  {\LARGE\bfseries Vulnerability Assessment Report}\\[0.5em]")
    lines.append(r"  {\large Generated by AEGIS on " + _tex_escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S")) + r"}")
    lines.append(r"\end{center}")
    lines.append(r"\vspace{1em}")
    lines.append("")

    lines.append(r"\noindent\textbf{Overview}\\[0.3em]")
    lines.append(rf"Systems in inventory: {len(systems)}\\")
    lines.append(rf"Matched vulnerabilities: {len(vulns)}\\")
    lines.append(rf"Risk assessment items: {len(assessment)}\\")
    lines.append(r"\vspace{1em}")
    lines.append("")

    lines.append(r"\noindent\textbf{Top risks}\\[0.3em]")
    lines.append(r"\begin{longtable}{p{2.5cm} p{3cm} p{2.5cm} p{1.5cm} p{6cm}}")
    lines.append(r"\toprule")
    lines.append(r"\textbf{CVE} & \textbf{System} & \textbf{Tier} & \textbf{Score} & \textbf{Justification} \\")
    lines.append(r"\midrule")
    lines.append(r"\endhead")
    for r in rows[:25]:
        cve = _tex_escape(str(r.get("cve_id", "")))
        sys_name = _tex_escape(str(r.get("affected_system", "")))
        tier = str(r.get("risk_tier", "MEDIUM")).upper()
        tier_color = "medium"
        if tier == "CRITICAL":
            tier_color = "critical"
        elif tier == "HIGH":
            tier_color = "high"
        elif tier == "LOW":
            tier_color = "low"
        score = float(r.get("composite_score", 0) or 0)
        just = _tex_escape(str(r.get("justification", ""))).replace("\n", " ")
        lines.append(
            rf"{cve} & {sys_name} & \textcolor{{{tier_color}}}{{\textbf{{{_tex_escape(tier)}}}}} & {score:.1f} & {just} \\"
        )
    lines.append(r"\bottomrule")
    lines.append(r"\end{longtable}")
    lines.append("")

    tool_summary = tool_findings_summary_to_latex(session=session)
    if tool_summary.strip():
        lines.append(tool_summary)

    tool_section = tool_outputs_to_latex(session=session)
    if tool_section.strip():
        lines.append(tool_section)

    lines.append(r"\end{document}")
    return "\n".join(lines)

