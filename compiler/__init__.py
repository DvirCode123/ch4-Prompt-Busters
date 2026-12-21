"""Public API of the AVL Policy Compiler.

The deterministic compiler does not require an LLM,
API credentials, or network access.
"""

from .diagnostics import (
    CompilationError,
    Diagnostic,
    Severity,
)

from .lexer import (
    Token,
    TokenType,
)

from .parser import (
    parse,
    parse_with_diagnostics,
)

from .ast import Program

from .semantic import (
    Organization,
    ConfigError,
)

from .pipeline import (
    Compiled,
    compile_policy,
)

# Optional English translation
from compiler.translation import compile_english


__all__ = [
    # Main compiler API
    "compile_policy",
    "Compiled",

    # Organization configuration
    "Organization",
    "ConfigError",

    # Diagnostics
    "CompilationError",
    "Diagnostic",
    "Severity",

    # Frontend API
    "Token",
    "TokenType",
    "parse",
    "parse_with_diagnostics",
    "Program",
]