"""Intermediate representation: a flat list of allow/deny rules.

The AST still contains ONLY WHEN. Lowering expands it, so the analysis and
the generator only ever deal with plain rules.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from string import ascii_uppercase

from . import ast

DENY_SUFFIXES = ascii_uppercase[1:]   # B..Z, so at most 25 conditions under ONLY WHEN


@dataclass(frozen=True)
class TimeWindow:
    start: str            # "08:00", inclusive
    end: str              # "18:00", exclusive
    inside: bool = True   # False: any time outside the window


@dataclass(frozen=True)
class Approval:
    role: str
    given: bool = True    # False: this role has not approved


Condition = TimeWindow | Approval


@dataclass(frozen=True)
class Rule:
    id: str
    source: ast.Policy
    effect: str                         # "allow" or "deny"
    conditions: tuple[Condition, ...]   # all of them must hold


def negate(c: Condition) -> Condition:
    if isinstance(c, TimeWindow):
        return replace(c, inside=not c.inside)
    return replace(c, given=not c.given)


def lower(program: ast.Program) -> list[Rule]:
    rules = []
    for p in program.policies:
        conditions = tuple(_condition(c) for c in p.conditions)
        rules.append(Rule(f"{p.policy_id}-A", p, p.effect.value, conditions))
        if p.only:
            # ALLOW x ONLY WHEN a AND b  also says  DENY x WHEN (not a) OR (not b).
            # The runtime ORs deny rules together, so one deny rule per condition.
            # A dropped condition would be a missing deny rule, so refuse rather
            # than let zip() cut the list short. Semantic check E212 reports this first.
            if len(conditions) > len(DENY_SUFFIXES):
                raise ValueError(f"{p.policy_id}: too many conditions under ONLY WHEN")
            for letter, c in zip(DENY_SUFFIXES, conditions):
                rules.append(Rule(f"{p.policy_id}-{letter}", p, "deny", (negate(c),)))
    return rules


def _condition(c: ast.Condition) -> Condition:
    if isinstance(c, ast.TimeBetween):
        return TimeWindow(str(c.start), str(c.end))
    if isinstance(c, ast.ApprovalRequired):
        return Approval(c.approver_role)
    raise TypeError(f"unknown condition node: {c!r}")
