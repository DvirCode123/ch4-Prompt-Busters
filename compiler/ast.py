"""AST for the policy DSL. Pure syntax: no checking that roles/resources exist."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Effect(Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class TimeOfDay:
    hour: int      # NOT range-checked here; semantic analysis rejects 29:00
    minute: int
    line: int = 0
    column: int = 0

    def __str__(self) -> str:
        return f"{self.hour:02d}:{self.minute:02d}"


@dataclass(frozen=True)
class TimeBetween:
    start: TimeOfDay
    end: TimeOfDay
    line: int = 0
    column: int = 0


@dataclass(frozen=True)
class ApprovalRequired:
    approver_role: str
    line: int = 0
    column: int = 0


Condition = TimeBetween | ApprovalRequired


@dataclass(frozen=True)
class Policy:
    effect: Effect
    subject: str                 # role name, e.g. "minion"
    action: str                  # e.g. "read"
    resource: str                # e.g. "avl_database"
    conditions: tuple[Condition, ...] = ()   # implicitly ANDed
    only: bool = False           # "ONLY WHEN": exclusive restriction (see semantics doc, section 9)
    policy_id: str | None = None # optional "AVL-001:" label
    line: int = 0                # for diagnostics and the compilation trace
    column: int = 0


@dataclass(frozen=True)
class Program:
    policies: tuple[Policy, ...] = field(default_factory=tuple)