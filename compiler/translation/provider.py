"""LLM providers. The translator only needs `complete(system, user) -> str`."""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from typing import Protocol

from .config import LLMConfig
from .errors import ProviderError


class LLMProvider(Protocol):
    """Anything with this method can be plugged in (real or fake)."""

    def complete(self, system: str, user: str) -> str:
        """Send one system + one user message; return the model's text."""
        ...


class OpenAICompatibleProvider:
    """Minimal client for `POST {base_url}/chat/completions` using only the stdlib.

    No SDK dependency. Swap in another class for non-OpenAI-style APIs.
    """

    def __init__(self, config: LLMConfig):
        self._config = config

    def complete(self, system: str, user: str) -> str:
        """Call the API. Raises ProviderError on any failure.

        Error messages contain the HTTP status or exception type only - never
        the request headers, key, or response body.
        """
        cfg = self._config
        body = json.dumps({
            "model": cfg.model,
            "temperature": 0,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request(
            cfg.base_url.rstrip("/") + "/chat/completions", data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "User-Agent": "avl-policy-compiler/1.0",
                     "Authorization": f"Bearer {cfg.api_key}"})
        try:
            with urllib.request.urlopen(req, timeout=cfg.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            return payload["choices"][0]["message"]["content"] or ""
        except urllib.error.HTTPError as e:
            raise ProviderError(f"LLM provider returned HTTP {e.code}") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as e:
            raise ProviderError(f"Could not reach LLM provider ({type(e).__name__})") from None
        except (ValueError, KeyError, IndexError, TypeError):
            raise ProviderError("LLM provider returned an unexpected response shape") from None