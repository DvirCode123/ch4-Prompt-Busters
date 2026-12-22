"""AST (abstract syntax tree) for the policy DSL.

The AST mirrors the *syntax* of what the user wrote. It does NOT check that
roles, actions or resources exist, or that times are valid - that is the job
of the semantic analyzer. All nodes are frozen (immutable) dataclasses, so a
later stage can never silently modify what the parser produced.

Every node carries the `line`/`column` where it started in the source; they
are used for error messages and for the compilation trace.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Effect(Enum):
    """What a policy does when it matches a request."""
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class TimeOfDay:
    """A clock time as written, e.g. 08:00.

    hour/minute are NOT range-checked here: `29:00` parses fine and is
    rejected later by semantic analysis.
    """
    hour: int
    minute: int
    line: int = 0
    column: int = 0

    def __str__(self) -> str:
        """Zero-padded HH:MM, e.g. 08:05."""
        return f"{self.hour:02d}:{self.minute:02d}"


@dataclass(frozen=True)
class TimeBetween:
    """Condition: `TIME BETWEEN <start> AND <end>`.

    Interval convention (to be fixed with Group 2): start inclusive, end
    exclusive. The parser only records the two endpoints.
    """
    start: TimeOfDay
    end: TimeOfDay
    line: int = 0
    column: int = 0


@dataclass(frozen=True)
class ApprovalRequired:
    """Condition: `APPROVAL BY <role>` - a human with that role must approve."""
    approver_role: str
    line: int = 0
    column: int = 0


@dataclass(frozen=True)
class NamedCondition:
    """Condition written as a bare name, e.g. `task_active`.

    The name stands for a fact that only the runtime can evaluate. Which names
    exist, and what they mean to the runtime, is declared in the organization
    file; the parser only records the name.
    """
    name: str
    line: int = 0
    column: int = 0


# Any condition that can appear after WHEN.
Condition = TimeBetween | ApprovalRequired | NamedCondition


@dataclass(frozen=True)
class Policy:
    """One rule: `[LABEL:] ALLOW|DENY <subject> TO <action> <resource> [ONLY] [WHEN ...]`.

    Attributes:
        effect: ALLOW or DENY.
        subject: role name as written, e.g. "minion".
        action: action name as written, e.g. "read".
        resource: resource name as written, e.g. "avl_database".
        conditions: all conditions after WHEN; they are implicitly ANDed.
            Empty tuple means "unconditional".
        only: True when written `ONLY WHEN`; an exclusive restriction that
            semantic analysis expands into an ALLOW + a DENY-outside rule.
        policy_id: the optional user label (e.g. "AVL-001"), else None.
        line, column: where the policy starts in the source.
    """
    effect: Effect
    subject: str
    action: str
    resource: str
    conditions: tuple[Condition, ...] = ()
    only: bool = False
    policy_id: str | None = None
    line: int = 0
    column: int = 0


@dataclass(frozen=True)
class Program:
    """The whole parsed file: an ordered tuple of policies."""
    policies: tuple[Policy, ...] = field(default_factory=tuple)