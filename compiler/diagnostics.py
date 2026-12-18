"""Errors and warnings shared by every compiler stage."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    ERROR = "ERROR"
    WARNING = "WARNING"


@dataclass(frozen=True)
class Diagnostic:
    code: str          # E0xx = lexer, E1xx = parser (semantic codes live elsewhere)
    message: str
    line: int
    column: int
    severity: Severity = Severity.ERROR

    def __str__(self) -> str:
        return (f"[{self.severity.value}] {self.code} at line {self.line}, "
                f"col {self.column}: {self.message}")


class CompilationError(Exception):
    """Raised when a stage finishes with at least one error."""

    def __init__(self, diagnostics: list[Diagnostic]):
        self.diagnostics = diagnostics
        super().__init__("\n".join(str(d) for d in diagnostics))