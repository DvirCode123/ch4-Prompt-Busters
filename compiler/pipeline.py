"""The whole compiler in one call: source text -> compiled policy."""
from __future__ import annotations

from typing import NamedTuple

from .analysis import analyze
from .diagnostics import CompilationError, Diagnostic
from .generator import emit, trace
from .ir import lower
from .parser import parse
from .report import effective_permissions
from .semantic import Organization, check
from .testgen import generate_tests


class Compiled(NamedTuple):
    policy: dict
    trace: list[dict]
    warnings: list[Diagnostic]
    tests: list[dict]
    permissions: list[str]


def compile_policy(source: str, org: Organization) -> Compiled:
    """Raises CompilationError on any error; nothing is produced in that case."""
    program = parse(source)
    errors = check(program, org)
    if errors:
        raise CompilationError(errors)
    rules = lower(program)
    return Compiled(emit(rules, org.timezone), trace(rules, source), analyze(rules),
                    generate_tests(rules, org), effective_permissions(rules, org))
