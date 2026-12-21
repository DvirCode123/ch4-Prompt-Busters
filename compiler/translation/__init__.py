"""Optional English -> DSL translation layer."""

from .config import LLMConfig

from .errors import (
    BadResponseError,
    InvalidTranslationError,
    LLMNotConfiguredError,
    ProviderError,
    TranslationError,
    TranslationRejected,
)

from .provider import (
    LLMProvider,
    OpenAICompatibleProvider,
)

from .translator import (
    Translation,
    Vocabulary,
    translate,
    translate_to_dsl,
    write_candidate,
)

from .pipeline import (
    TranslatedCompilation,
    compile_english,
)


__all__ = [
    "LLMConfig",
    "LLMProvider",
    "OpenAICompatibleProvider",
    "Vocabulary",
    "Translation",
    "translate",
    "translate_to_dsl",
    "write_candidate",
    "TranslatedCompilation",
    "compile_english",
    "TranslationError",
    "LLMNotConfiguredError",
    "ProviderError",
    "BadResponseError",
    "TranslationRejected",
    "InvalidTranslationError",
]