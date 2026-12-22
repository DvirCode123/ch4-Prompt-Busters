"""Integration between English translation and deterministic compilation."""

from __future__ import annotations

from typing import NamedTuple

from ..diagnostics import CompilationError
from ..pipeline import Compiled, compile_policy
from ..semantic import Organization

from .config import LLMConfig
from .errors import (
    InvalidTranslationError,
    LLMNotConfiguredError,
)
from .provider import (
    LLMProvider,
    OpenAICompatibleProvider,
)
from .translator import (
    Vocabulary,
    translate_to_dsl,
)


class TranslatedCompilation(NamedTuple):
    """A translated DSL candidate and its compiled artifacts."""

    dsl: str
    compiled: Compiled


def compile_english(
    source: str,
    org: Organization,
    provider: LLMProvider | None = None,
) -> TranslatedCompilation:
    """Translate English into DSL and compile it deterministically.

    If no provider is supplied, load the LLM configuration from
    environment variables.

    This function does not write files or deploy policies.

    Successful compilation does not guarantee that the generated DSL
    preserves the meaning of the original English policy.
    Human review is still required.
    """

    if provider is None:
        config = LLMConfig.from_env()

        if config is None:
            raise LLMNotConfiguredError(
                "English translation requires LLM_API_KEY, "
                "LLM_MODEL and LLM_BASE_URL."
            )

        provider = OpenAICompatibleProvider(config)

    vocabulary = Vocabulary.from_org(org)

    # English -> candidate DSL
    dsl = translate_to_dsl(
        source,
        vocabulary,
        provider,
    )

    # Candidate DSL -> deterministic compiler
    try:
        compiled = compile_policy(dsl, org)

    except CompilationError as error:
        raise InvalidTranslationError(
            dsl,
            [str(d) for d in error.diagnostics],
        ) from error

    return TranslatedCompilation(
        dsl=dsl,
        compiled=compiled,
    )