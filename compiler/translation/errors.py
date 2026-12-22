"""Exceptions for the translation layer. None of them ever carries the API key."""
from __future__ import annotations


class TranslationError(Exception):
    """Base class: translation failed; there is no usable candidate policy."""


class LLMNotConfiguredError(TranslationError):
    """English translation was requested but no LLM is configured."""


class ProviderError(TranslationError):
    """Network / HTTP / timeout failure talking to the LLM provider."""


class BadResponseError(TranslationError):
    """The provider answered, but the answer was empty or malformed."""


class TranslationRejected(TranslationError):
    """The model said the input is ambiguous or unsupported (no DSL produced).

    Attributes:
        status: "ambiguous" or "unsupported".
        issues: the model's explanation, for the human reviewer.
    """

    def __init__(self, status: str, issues: list[str]):
        self.status = status
        self.issues = issues
        super().__init__(f"Translation {status}: " + "; ".join(issues))


class InvalidTranslationError(TranslationError):
    """The model returned DSL that fails deterministic checks.

    Attributes:
        dsl: the rejected candidate, kept so a human can inspect it.
        problems: human-readable list of what is wrong.
    """

    def __init__(self, dsl: str, problems: list[str]):
        self.dsl = dsl
        self.problems = problems
        super().__init__("Generated DSL is invalid: " + "; ".join(problems))