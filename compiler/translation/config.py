"""LLM provider configuration, read from environment variables only."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class LLMConfig:
    """Connection settings for an OpenAI-compatible chat endpoint.

    Environment variables: LLM_API_KEY, LLM_MODEL, LLM_BASE_URL,
    LLM_TIMEOUT (seconds, optional, default 30).
    """
    api_key: str
    model: str
    base_url: str
    timeout: float = 30.0

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "LLMConfig | None":
        """Return a config, or None when the LLM is not (fully) configured.

        None means "no LLM": callers must then refuse English input instead
        of guessing. A malformed LLM_TIMEOUT also counts as misconfiguration.
        """
        env = os.environ if env is None else env
        key = (
                env.get("LLM_API_KEY", "").strip()
                or env.get("TF_API_KEY", "").strip()
        )

        base = (
                env.get("LLM_BASE_URL", "").strip()
                or env.get("TF_BASE_URL", "").strip()
        )

        model = env.get("LLM_MODEL", "").strip()
        if not (key and model and base):
            return None
        try:
            timeout = float(env.get("LLM_TIMEOUT", "30"))
        except ValueError:
            return None
        if timeout <= 0:
            return None
        return cls(key, model, base, timeout)

    def __repr__(self) -> str:
        """Never show the key (logs, tracebacks, test output)."""
        return (f"LLMConfig(api_key='***', model={self.model!r}, "
                f"base_url={self.base_url!r}, timeout={self.timeout})")