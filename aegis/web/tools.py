from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass

from aegis.utils import config as cfg


@dataclass
class ToolRun:
    ok: bool
    stdout: str
    stderr: str
    exit_code: int
    note: str = ""
    findings_count: int = 0
    summary: str = ""


def _run(cmd: list[str], *, cwd: str | None = None, timeout_s: int = 300) -> ToolRun:
    try:
        run_kw: dict = dict(
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
        )
        # Avoid extra console windows on Windows; improves capture for some CLIs.
        if sys.platform == "win32":
            run_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(cmd, **run_kw)
        return ToolRun(
            ok=proc.returncode == 0,
            stdout=(proc.stdout or "")[:20000],
            stderr=(proc.stderr or "")[:20000],
            exit_code=proc.returncode,
        )
    except subprocess.TimeoutExpired as exc:
        return ToolRun(ok=False, stdout=(exc.stdout or "")[:20000], stderr="Timeout", exit_code=124, note="timeout")
    except Exception as exc:
        return ToolRun(ok=False, stdout="", stderr=str(exc), exit_code=1, note="exception")


def run_trivy(*, target_dir: str, timeout_s: int = 300) -> ToolRun:
    exe = shutil.which("trivy")
    if not exe:
        return ToolRun(ok=False, stdout="", stderr="", exit_code=127, note="trivy_not_installed")
    # Keep demo output concise.
    cmd = [exe, "fs", "--scanners", "vuln,secret,config", "--quiet", "--no-progress", target_dir]
    return _run(cmd, cwd=target_dir, timeout_s=timeout_s)


def run_semgrep(*, target_dir: str, timeout_s: int = 300) -> ToolRun:
    exe = shutil.which("semgrep")
    if not exe:
        return ToolRun(ok=False, stdout="", stderr="", exit_code=127, note="semgrep_not_installed")
    # Offline-friendly defaults: if rule download fails, we still return stderr.
    cmd = [exe, "--config", "auto", "--quiet", target_dir]
    return _run(cmd, cwd=target_dir, timeout_s=timeout_s)


def run_snyk(*, target_dir: str, timeout_s: int = 300) -> ToolRun:
    """
    Run Snyk in a repo directory.

    Note: Snyk typically requires auth (`SNYK_TOKEN` / `snyk auth`).
    We still capture stderr so demo mode can fall back to sample output.
    """
    exe = shutil.which("snyk")
    if not exe:
        return ToolRun(ok=False, stdout="", stderr="", exit_code=127, note="snyk_not_installed")
    # Try JSON output (easier to summarize); still useful even if exit != 0 due to findings.
    # We run from inside target_dir so Snyk can auto-detect projects.
    cmd = [exe, "test", "--all-projects", "--json"]
    result = _run(cmd, cwd=target_dir, timeout_s=timeout_s)
    out = (result.stdout or "").strip()
    err = (result.stderr or "").strip()
    if not out and not err and result.exit_code != 0:
        result.stderr = (
            "Snyk exited with no stdout/stderr (common on Windows when output is not piped).\n"
            "Fix: run `snyk auth` (or set SNYK_TOKEN) in the same environment you use for `aegis`, "
            "then from the scan folder run: snyk test --all-projects --json\n"
            "If that prints JSON or an error message here, the next AEGIS scan should capture it."
        )
        result.note = result.note or "no_output"
    # Snyk exits non-zero when vulnerabilities are found; that is still a successful scan.
    try:
        parsed = json.loads(result.stdout or "{}")
        if isinstance(parsed, list):
            if any(isinstance(item, dict) and item.get("vulnerabilities") is not None for item in parsed):
                result.ok = True
                result.note = result.note or "findings_present"
        elif isinstance(parsed, dict) and parsed.get("vulnerabilities") is not None:
            result.ok = True
            result.note = result.note or "findings_present"
    except Exception:
        pass
    return result


def summarize_findings(*, tool: str, run: ToolRun) -> ToolRun:
    """
    Best-effort summary of findings count for dashboards/reports.
    Mutates and returns ToolRun.
    """
    text = (run.stdout or "") + "\n" + (run.stderr or "")
    tool_l = tool.lower()
    count = 0
    summary = ""

    if tool_l == "trivy":
        # Look for: Total: 4 (UNKNOWN: 0, LOW: 1, MEDIUM: 3, HIGH: 0, CRITICAL: 0)
        import re

        m = re.search(r"Total:\s*(\d+)", text)
        if m:
            count = int(m.group(1))
            summary = f"{count} finding(s) total"
    elif tool_l == "semgrep":
        import re

        m = re.search(r"(\d+)\s+Code Findings", text)
        if m:
            count = int(m.group(1))
            summary = f"{count} code finding(s)"
        else:
            # fallback heuristic: count rule markers
            count = text.count("python.") + text.count("javascript.")
            if count:
                summary = f"{count} potential issue marker(s)"
    elif tool_l == "snyk":
        # If JSON, parse "vulnerabilities" array.
        try:
            j = json.loads(run.stdout or "{}")
            if isinstance(j, list):
                count = sum(len(item.get("vulnerabilities", []) or []) for item in j if isinstance(item, dict))
            elif isinstance(j, dict):
                vulns = j.get("vulnerabilities")
                if isinstance(vulns, list):
                    count = len(vulns)
            if count:
                summary = f"{count} issue(s) reported"
        except Exception:
            pass
        if count == 0:
            import re

            m = re.search(r"found\s+(\d+)\s+issues?", text, flags=re.IGNORECASE)
            if m:
                count = int(m.group(1))
                summary = f"{count} issue(s) reported"
    run.findings_count = int(count or 0)
    run.summary = summary
    return run

