"""English -> candidate DSL, with deterministic checks on the result.

Important: passing these checks does NOT prove the DSL means what the English
meant (a reversed ALLOW/DENY is perfectly valid DSL). A human must review the
DSL and the effective-permissions report before anything is deployed.
"""
from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from ..parser import parse_with_diagnostics
from .errors import (BadResponseError, InvalidTranslationError,
                     TranslationRejected)
from .prompts import build_system_prompt, build_user_message
from .provider import LLMProvider

MAX_SOURCE_CHARS = 20_000      # explicit limit; larger inputs are refused
MAX_RESPONSE_CHARS = 50_000


@dataclass(frozen=True)
class Vocabulary:
    """The organization's vocabulary available to the translator."""

    roles: tuple[str, ...]
    resources: Mapping[str, tuple[str, ...]]
    conditions: tuple[str, ...] = ()

    @classmethod
    def from_org(cls, org) -> "Vocabulary":
        return cls(
            roles=tuple(sorted(org.roles)),
            resources={
                resource: tuple(sorted(actions))
                for resource, actions
                in sorted(org.resources.items())
            },
            conditions=tuple(sorted(org.conditions)),
        )


@dataclass(frozen=True)
class Translation:
    """Result of one translation attempt."""
    status: str            # "ok" | "ambiguous" | "unsupported"
    dsl: str               # candidate DSL ("" unless status == "ok")
    issues: tuple[str, ...]


def _parse_response(raw: str) -> Translation:
    """Parse and validate the model's structured response."""

    if not isinstance(raw, str):
        raise BadResponseError(
            "LLM response must be a string"
        )

    if not raw.strip():
        raise BadResponseError(
            "LLM returned an empty response"
        )

    if len(raw) > MAX_RESPONSE_CHARS:
        raise BadResponseError(
            "LLM response is too large"
        )

    text = raw.strip()

    # Tolerate Markdown code fences.
    if text.startswith("```") and text.endswith("```"):
        text = text[3:-3].strip()

        if text.lower().startswith("json"):
            text = text[4:].strip()

    try:
        obj = json.loads(text)

    except ValueError:
        raise BadResponseError(
            "LLM response is not valid JSON"
        ) from None

    if not isinstance(obj, dict):
        raise BadResponseError(
            "LLM response is not a JSON object"
        )

    # All three fields are mandatory.
    required_fields = {"status", "dsl", "issues"}

    if not required_fields.issubset(obj):
        raise BadResponseError(
            "LLM response is missing required fields"
        )

    status = obj["status"]
    dsl = obj["dsl"]
    issues = obj["issues"]

    if status not in ("ok", "ambiguous", "unsupported"):
        raise BadResponseError(
            "LLM response has an invalid 'status'"
        )

    if (
        not isinstance(dsl, str)
        or not isinstance(issues, list)
        or not all(isinstance(i, str) for i in issues)
    ):
        raise BadResponseError(
            "LLM response has fields of the wrong type"
        )

    if status == "ok":
        if not dsl.strip():
            raise BadResponseError(
                "LLM said 'ok' but returned no DSL"
            )

        if issues:
            raise BadResponseError(
                "LLM returned unresolved issues with an ok status"
            )

    else:
        if dsl.strip():
            raise BadResponseError(
                "LLM returned DSL together with a non-ok status"
            )

        if not issues:
            issues = ["The model gave no explanation."]

    return Translation(
        status=status,
        dsl=dsl.strip() if status == "ok" else "",
        issues=tuple(issues),
    )


def _check_candidate(dsl: str, vocab: Vocabulary) -> None:
    """Deterministic first line of defence on LLM output.

    Runs the real lexer+parser, then rejects any role/resource/action outside
    the vocabulary. (The backend's semantic analyzer is still the authority
    and runs again at compile time.)
    """
    program, diags = parse_with_diagnostics(dsl)
    problems = [str(d) for d in diags]
    if not program.policies and not diags:
        problems.append("no policies in generated DSL")
    for p in program.policies:
        if p.subject not in vocab.roles:
            problems.append(f"line {p.line}: unknown role {p.subject!r}")
        acts = vocab.resources.get(p.resource)
        if acts is None:
            problems.append(f"line {p.line}: unknown resource {p.resource!r}")
        elif p.action not in acts:
            problems.append(f"line {p.line}: action {p.action!r} not supported by {p.resource!r}")
        for c in p.conditions:
            role = getattr(c, "approver_role", None)
            if role is not None and role not in vocab.roles:
                problems.append(f"line {c.line}: unknown approver role {role!r}")
    if problems:
        raise InvalidTranslationError(dsl, problems)


def translate(source: str, vocab: Vocabulary, provider: LLMProvider) -> Translation:
    """Ask the provider to translate; return a Translation (any status).

    Raises:
        ValueError: empty or oversized source.
        ProviderError / BadResponseError: provider or response problems.
        InvalidTranslationError: status "ok" but the DSL fails checks.
    """
    if not source or not source.strip():
        raise ValueError("English policy text is empty")
    if len(source) > MAX_SOURCE_CHARS:
        raise ValueError(f"English policy text exceeds {MAX_SOURCE_CHARS} characters")
    raw = provider.complete(
        build_system_prompt(
            vocab.roles,
            vocab.resources,
            vocab.conditions,
        ),
        build_user_message(source),
    )
    result = _parse_response(raw)
    if result.status == "ok":
        _check_candidate(result.dsl, vocab)
    return result


def translate_to_dsl(source: str, vocab: Vocabulary, provider: LLMProvider) -> str:
    """Like translate(), but returns only the candidate DSL text.

    Raises TranslationRejected when the model reports ambiguous/unsupported
    input - there is deliberately no DSL in that case.
    """
    result = translate(source, vocab, provider)
    if result.status != "ok":
        raise TranslationRejected(result.status, list(result.issues))
    return result.dsl


def write_candidate(dsl: str, path: str | Path) -> Path:
    """Save candidate DSL for human review (atomic replace).

    This writes ONLY the candidate file. It never touches policy.json or any
    active runtime artifact - deployment stays a separate, human decision.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(dsl.rstrip() + "\n")
    os.replace(tmp, path)
    return path