"""Data structures only. Nothing here knows about LLMs, MCP or files."""
from dataclasses import dataclass, field
from datetime import datetime, time
from enum import Enum
from zoneinfo import ZoneInfo


class Effect(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"   # the caller must find a valid human approval
    INDETERMINATE = "INDETERMINATE"         # could not decide, the caller must treat it as a block


@dataclass
class Decision:
    effect: Effect
    reason: str          # for the audit log only, never show it to the user or the LLM
    rule_id: str = None
    approval: dict = None    # for REQUIRE_APPROVAL: {"approver_role": ..., "ttl_seconds": ...}


@dataclass
class AuthorizationRequest:
    """WHAT is being attempted. Everything except action and resource is a fact about the
    target, taken from OUR catalog, never from the LLM."""
    action: str
    resource: str
    classification: str = None        # classification of the data that is touched
    mission: str = None               # mission the data belongs to
    recipient_level: str = None       # level of the person who receives something
    destination_level: str = None     # level of an external destination
    destination_approved: bool = None


@dataclass
class TrustedContext:
    """WHO and WHEN. Must come from a trusted source, never from the LLM."""
    subject_role: str
    now: datetime                # must have a timezone
    subject_id: str = None       # only for the audit log for now
    level: str = "default"       # the person's level
    task_id: str = None          # the person's active mission (None = not on a mission)
    session_taint: str = None    # the highest classification this session has seen so far


@dataclass
class Condition:
    type: str                    # time_range, outside_time_range, task_active, resource_in_task,
                                 # destination_approved, clearance_covers
    start: time = None           # time conditions only
    end: time = None
    tz: ZoneInfo = None
    holder: str = None           # clearance_covers only: subject / recipient / destination
    data: str = None             # clearance_covers only: resource / session_taint


@dataclass
class Rule:
    id: str
    effect: Effect
    subject_role: str
    action: str
    resource: str
    conditions: list = field(default_factory=list)   # all of them must hold
    level: str = "default"       # the MINIMUM level the person needs for the rule to apply
    approval: dict = None        # only for require_approval


@dataclass
class Policy:
    schema_version: str
    default_effect: Effect
    combining_algorithm: str
    rules: list
    levels: list = field(default_factory=lambda: ["default", "worker", "admin"])   # lowest first
    classifications: dict = field(default_factory=dict)   # classification -> minimum level to see it
