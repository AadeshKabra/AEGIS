from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


class PdfBuildError(RuntimeError):
    pass


def ensure_tectonic() -> str:
    exe = shutil.which("tectonic")
    if not exe:
        raise PdfBuildError(
            "tectonic is not installed. Install it and retry.\n"
            "macOS (Homebrew): brew install tectonic\n"
            "Docs: https://tectonic-typesetting.github.io/"
        )
    return exe


def compile_tex_to_pdf(*, tex_path: str | Path, out_dir: str | Path) -> Path:
    """
    Compile a .tex file into a PDF using tectonic.
    Returns the path to the generated PDF.
    """
    exe = ensure_tectonic()
    tex_path = Path(tex_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [exe, "--outdir", str(out_dir), str(tex_path)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except Exception as exc:
        raise PdfBuildError(f"Failed to execute tectonic: {exc}") from exc

    if proc.returncode != 0:
        tail = (proc.stdout + "\n" + proc.stderr).strip()[-4000:]
        raise PdfBuildError(f"tectonic failed (exit {proc.returncode}).\n{tail}")

    pdf_path = out_dir / (tex_path.stem + ".pdf")
    if not pdf_path.is_file():
        raise PdfBuildError("tectonic completed but PDF was not produced.")
    return pdf_path

