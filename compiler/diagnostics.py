"""Errors and warnings shared by every compiler stage.

Every stage (lexer, parser, later the semantic analyzer) reports problems as
`Diagnostic` objects instead of printing or raising ad-hoc exceptions, so the
CLI and the tests can treat them all the same way.

Code ranges:
    E0xx  lexer errors        (E001 = unexpected character)
    E1xx  parser errors       (E101-E104, see parser.py)
    E2xx+ reserved for the semantic analyzer / policy analyzer
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    """How serious a diagnostic is. Any ERROR makes compilation fail."""
    ERROR = "ERROR"
    WARNING = "WARNING"


@dataclass(frozen=True)
class Diagnostic:
    """One problem found in the policy source.

    Attributes:
        code: Stable identifier such as "E101" (tests assert on these).
        message: Human-readable explanation.
        line: 1-based line number in the source text.
        column: 1-based column number in that line.
        severity: ERROR (default) or WARNING.
    """
    code: str
    message: str
    line: int
    column: int
    severity: Severity = Severity.ERROR

    def __str__(self) -> str:
        """Format like: [ERROR] E101 at line 2, col 5: Expected 'TO', found 'read'."""
        return (f"[{self.severity.value}] {self.code} at line {self.line}, "
                f"col {self.column}: {self.message}")


class CompilationError(Exception):
    """Raised when a stage finishes with at least one error.

    Attributes:
        diagnostics: every Diagnostic that caused the failure, so callers can
        print them or inspect them programmatically.
    """

    def __init__(self, diagnostics: list[Diagnostic]):
        self.diagnostics = diagnostics
        super().__init__("\n".join(str(d) for d in diagnostics))