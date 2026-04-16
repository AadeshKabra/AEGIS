import os
from pathlib import Path
from dotenv import load_dotenv

# Directory containing the loaded `.env` (repo root when developing); used to resolve relative paths.
PROJECT_ROOT: Path | None = None


def _load_dotenv_file() -> None:
    """
    Find .env reliably:
    - Walk upward from this file (works for editable installs).
    - Else walk upward from cwd (works when the package lives in site-packages).
    Prefer a .env whose directory contains a `samples/` folder (repo root), so
    PROJECT_ROOT matches the inventory path even if another .env exists higher up.
    override=True so values in .env win over empty shell exports.
    """
    global PROJECT_ROOT
    here = Path(__file__).resolve()

    def collect_env_files(anchor: Path) -> list[Path]:
        start = anchor if anchor.is_dir() else anchor.parent
        found: list[Path] = []
        for ancestor in [start, *start.parents]:
            candidate = ancestor / ".env"
            if candidate.is_file():
                found.append(candidate)
        return found

    candidates = collect_env_files(here) or collect_env_files(Path.cwd())
    env_path: Path | None = None
    if candidates:
        with_samples = [p for p in candidates if (p.parent / "samples").is_dir()]
        env_path = with_samples[0] if with_samples else candidates[0]
    if env_path is not None:
        PROJECT_ROOT = env_path.parent.resolve()
        load_dotenv(dotenv_path=env_path, override=True)


_load_dotenv_file()


def _env(name: str, default: str = "") -> str:
    v = os.getenv(name, default)
    return v.strip() if isinstance(v, str) else default


# ── LLM backend ──────────────────────────────────────────────────────
LLM_BACKEND: str = _env("LLM_BACKEND", "featherless").lower()
OLLAMA_MODEL: str = _env("OLLAMA_MODEL", "qwen2.5-coder:7b-instruct")
ANTHROPIC_API_KEY: str = _env("ANTHROPIC_API_KEY")
FEATHERLESS_API_KEY: str = _env("FEATHERLESS_API_KEY")
FEATHERLESS_MODELS: tuple[str, ...] = (
    "microsoft/Phi-4-mini-instruct",
)
FEATHERLESS_MODEL: str = _env("FEATHERLESS_MODEL") or FEATHERLESS_MODELS[0]

# OpenAI-compatible HTTP API (OpenAI, OpenRouter, Together, Groq, etc.)
OPENAI_API_KEY: str = _env("OPENAI_API_KEY")
OPENAI_BASE_URL: str = _env("OPENAI_BASE_URL", "https://api.openai.com/v1")
OPENAI_MODEL: str = _env("OPENAI_MODEL", "gpt-4o-mini")

# ── NVD API ──────────────────────────────────────────────────────────
NVD_API_KEY: str = _env("NVD_API_KEY")

# ── SonarQube / SonarCloud ────────────────────────────────────────────
SONAR_TOKEN: str = _env("SONAR_TOKEN")
SONAR_HOST_URL: str = _env("SONAR_HOST_URL", "http://localhost:9000")

_VALID_BACKENDS = {"ollama", "claude", "featherless", "openai"}


def validate():
    """Fail loudly if required config is missing. Call once at startup."""
    if LLM_BACKEND not in _VALID_BACKENDS:
        raise ValueError(
            f"LLM_BACKEND='{LLM_BACKEND}' is not valid. "
            f"Choose one of: {', '.join(_VALID_BACKENDS)}"
        )

    if LLM_BACKEND == "claude" and not ANTHROPIC_API_KEY:
        raise ValueError(
            "LLM_BACKEND=claude requires ANTHROPIC_API_KEY to be set in .env\n"
            "Get your key at: https://console.anthropic.com"
        )

    if LLM_BACKEND == "featherless" and not FEATHERLESS_API_KEY:
        raise ValueError(
            "LLM_BACKEND=featherless requires FEATHERLESS_API_KEY. "
            "Add it to a .env file in this repo (or any parent of your cwd), then run: "
            "pip install -e . && unset FEATHERLESS_API_KEY"
        )

    if LLM_BACKEND == "openai" and not OPENAI_API_KEY:
        raise ValueError(
            "LLM_BACKEND=openai requires OPENAI_API_KEY in .env "
            "(and optionally OPENAI_BASE_URL, OPENAI_MODEL for OpenAI-compatible providers)."
        )
