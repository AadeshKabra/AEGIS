from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class ToolRun:
    ok: bool
    stdout: str
    stderr: str
    exit_code: int
    note: str = ""


def _run(cmd: list[str], *, cwd: str | None = None, timeout_s: int = 300) -> ToolRun:
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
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

