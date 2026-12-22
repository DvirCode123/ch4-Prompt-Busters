"""Intermediate representation: a flat list of rules in the runtime's terms.

The AST still contains ONLY WHEN and APPROVAL BY. Lowering turns them into what
the enforcer understands: allow / deny / require_approval rules with conditions.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from string import ascii_uppercase

from . import ast


@dataclass(frozen=True)
class TimeWindow:
    start: str            # "08:00", inclusive
    end: str              # "18:00", exclusive
    inside: bool = True   # False: any time outside the window


@dataclass(frozen=True)
class Named:
    name: str             # a fact the runtime evaluates, declared in the organization file


Condition = TimeWindow | Named


@dataclass(frozen=True)
class Rule:
    id: str
    source: ast.Policy
    effect: str                         # "allow", "deny" or "require_approval"
    conditions: tuple[Condition, ...]   # all of them must hold
    approver: str | None = None         # role that must approve; require_approval only


def lower(program: ast.Program) -> list[Rule]:
    rules = []
    for p in program.policies:
        approver = next((c.approver_role for c in p.conditions
                         if isinstance(c, ast.ApprovalRequired)), None)
        conditions = tuple(_condition(c) for c in p.conditions
                           if not isinstance(c, ast.ApprovalRequired))
        # "ALLOW ... WHEN APPROVAL BY r" is not an allow: the runtime must first
        # find a valid approval. require_approval outranks allow, so no other
        # ALLOW rule can skip the approval while this rule applies.
        effect = "require_approval" if approver else p.effect.value
        own = [Rule(f"{p.policy_id}-A", p, effect, conditions, approver)]
        if p.only:
            # ONLY also forbids the action when a condition does not hold. The
            # runtime can negate a time window, so that becomes a deny rule.
            # It cannot negate a named condition; for those, semantic check E213
            # guarantees that no other ALLOW exists for the same action.
            for c in conditions:
                if isinstance(c, TimeWindow):
                    letter = ascii_uppercase[len(own)]
                    own.append(Rule(f"{p.policy_id}-{letter}", p, "deny", (replace(c, inside=False),)))
        rules += own
    return rules


def _condition(c: ast.Condition) -> Condition:
    if isinstance(c, ast.TimeBetween):
        return TimeWindow(str(c.start), str(c.end))
    if isinstance(c, ast.NamedCondition):
        return Named(c.name)
    raise TypeError(f"unknown condition node: {c!r}")
