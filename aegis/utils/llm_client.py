"""
LLM abstraction layer — Featherless, OpenAI-compatible APIs, Ollama, and Claude.

All agents call LLMClient().chat(...). The backend is controlled by LLM_BACKEND
and model IDs in .env (see aegis.utils.config).

Interface (contractual — do not change signatures):
    llm = LLMClient()
    response: str = llm.chat(messages, system)
"""

import logging
from aegis.utils import config as cfg

logger = logging.getLogger(__name__)


class LLMClient:
    def __init__(self):
        cfg.validate()
        self.backend = cfg.LLM_BACKEND
        self._client = self._build_client()

    # ------------------------------------------------------------------ #
    # Public interface — all agents use this and only this                 #
    # ------------------------------------------------------------------ #

    def chat(self, messages: list[dict], system: str = "", *, ollama_json: bool = False) -> str:
        """
        Send a conversation to the configured LLM and return the response text.

        Args:
            messages: List of {"role": "user"|"assistant", "content": str}
            system:   Optional system prompt string.
            ollama_json: If True: Ollama uses format=json; OpenAI-compatible uses response_format json_object.

        Returns:
            The model's response as a plain string.

        Raises:
            RuntimeError: On API error, with a descriptive message.
        """
        try:
            if self.backend == "ollama":
                return self._chat_ollama(messages, system, json_mode=ollama_json)
            elif self.backend == "claude":
                return self._chat_claude(messages, system)
            elif self.backend == "featherless":
                return self._chat_featherless(messages, system)
            elif self.backend == "openai":
                return self._chat_openai(messages, system, json_mode=ollama_json)
        except Exception as exc:
            msg = f"[LLMClient/{self.backend}] API call failed: {exc}"
            logger.error(msg)
            raise RuntimeError(msg) from exc

    # ------------------------------------------------------------------ #
    # Backend implementations                                              #
    # ------------------------------------------------------------------ #

    def _build_client(self):
        if self.backend == "ollama":
            import ollama  # noqa: F401 — just validate import
            return None  # ollama module is used directly
        elif self.backend == "claude":
            import anthropic
            return anthropic.Anthropic(api_key=cfg.ANTHROPIC_API_KEY)
        elif self.backend == "featherless":
            try:
                from openai import OpenAI
            except ImportError:
                raise ImportError(
                    "Featherless backend requires the 'openai' package.\n"
                    "Run: pip install openai"
                )
            return OpenAI(
                base_url="https://api.featherless.ai/v1",
                api_key=cfg.FEATHERLESS_API_KEY,
            )
        elif self.backend == "openai":
            try:
                from openai import OpenAI
            except ImportError:
                raise ImportError(
                    "OpenAI-compatible backend requires the 'openai' package.\n"
                    "Run: pip install openai"
                )
            return OpenAI(
                base_url=cfg.OPENAI_BASE_URL,
                api_key=cfg.OPENAI_API_KEY,
            )

    def _chat_ollama(self, messages: list[dict], system: str, *, json_mode: bool = False) -> str:
        import ollama

        full_messages = []
        if system:
            full_messages.append({"role": "system", "content": system})
        full_messages.extend(messages)

        kwargs: dict = {
            "model": cfg.OLLAMA_MODEL,
            "messages": full_messages,
        }
        if json_mode:
            kwargs["format"] = "json"

        response = ollama.chat(**kwargs)
        content = response["message"]["content"]
        return content if isinstance(content, str) else ""

    def _chat_claude(self, messages: list[dict], system: str) -> str:
        kwargs = {
            "model": "claude-opus-4-5",
            "max_tokens": 4096,
            "messages": messages,
        }
        if system:
            kwargs["system"] = system

        response = self._client.messages.create(**kwargs)
        return response.content[0].text

    def _chat_featherless(self, messages: list[dict], system: str) -> str:
        full_messages = []
        if system:
            full_messages.append({"role": "system", "content": system})
        full_messages.extend(messages)

        # Phi-4-mini on Featherless has a 4096-token context window.
        # Use conservative token estimate: 1 token ≈ 3 characters for code/JSON.
        MODEL_CTX = 4096
        MAX_OUTPUT = 1024
        INPUT_BUDGET_TOKENS = MODEL_CTX - MAX_OUTPUT  # 3072 tokens
        INPUT_BUDGET_CHARS = INPUT_BUDGET_TOKENS * 3   # ~9216 chars (conservative)

        total_chars = sum(len(m.get("content", "")) for m in full_messages)
        while total_chars > INPUT_BUDGET_CHARS:
            # Find the largest user message and trim it
            trimmed = False
            for m in reversed(full_messages):
                if m["role"] == "user" and len(m["content"]) > 300:
                    m["content"] = m["content"][:len(m["content"]) // 2] + "\n[truncated]"
                    trimmed = True
                    break
            if not trimmed:
                break
            total_chars = sum(len(m.get("content", "")) for m in full_messages)

        response = self._client.chat.completions.create(
            model=cfg.FEATHERLESS_MODEL,
            messages=full_messages,
            max_tokens=MAX_OUTPUT,
        )
        return response.choices[0].message.content

    def _chat_openai(self, messages: list[dict], system: str, *, json_mode: bool = False) -> str:
        """OpenAI-compatible Chat Completions (OpenAI, OpenRouter, Together, Groq, etc.)."""
        full_messages = []
        if system:
            full_messages.append({"role": "system", "content": system})
        full_messages.extend(messages)

        # Conservative budget for large-context models; trim huge user blobs like Featherless.
        MODEL_CTX = 128000
        MAX_OUTPUT = 4096
        INPUT_BUDGET_TOKENS = MODEL_CTX - MAX_OUTPUT
        INPUT_BUDGET_CHARS = INPUT_BUDGET_TOKENS * 3

        total_chars = sum(len(m.get("content", "")) for m in full_messages)
        while total_chars > INPUT_BUDGET_CHARS:
            trimmed = False
            for m in reversed(full_messages):
                if m["role"] == "user" and len(m["content"]) > 300:
                    m["content"] = m["content"][: len(m["content"]) // 2] + "\n[truncated]"
                    trimmed = True
                    break
            if not trimmed:
                break
            total_chars = sum(len(m.get("content", "")) for m in full_messages)

        kwargs: dict = {
            "model": cfg.OPENAI_MODEL,
            "messages": full_messages,
            "max_tokens": MAX_OUTPUT,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        response = self._client.chat.completions.create(**kwargs)
        return response.choices[0].message.content or ""
