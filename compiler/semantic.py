"""Semantic checks: does every policy make sense for this organization?"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo

from .ast import ApprovalRequired, Effect, NamedCondition, Policy, Program, TimeBetween
from .diagnostics import Diagnostic
from .lexer import KEYWORDS

_NAME = re.compile(r"[a-z_][a-z0-9_\-]*\Z")   # a lower-case DSL identifier


class ConfigError(Exception):
    """The organization file is missing, malformed or names things the DSL cannot express."""


@dataclass(frozen=True)
class Organization:
    timezone: str
    roles: frozenset[str]
    resources: dict[str, frozenset[str]]   # resource -> actions it supports
    # Conditions only the runtime can evaluate: DSL name -> the condition object
    # the runtime expects, copied into policy.json as it is.
    conditions: dict[str, dict] = field(default_factory=dict)
    approval_ttl: dict[str, int] = field(default_factory=dict)   # approver role -> seconds
    levels: list | None = None             # passed through to policy.json
    classifications: dict | None = None    # passed through to policy.json

    @classmethod
    def load(cls, path) -> Organization:
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            raise ConfigError(f"cannot read {path}: {e}") from e
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw) -> Organization:
        problems = []
        if not isinstance(raw, dict):
            raise ConfigError("organization file must be a JSON object")

        timezone = raw.get("timezone")
        try:
            ZoneInfo(timezone)
        except (TypeError, ValueError, KeyError, OSError):   # unknown zones raise a KeyError subclass
            problems.append(f"timezone: {timezone!r} is not a known IANA timezone")

        roles = raw.get("roles")
        if not isinstance(roles, list) or not roles:
            problems.append("roles: expected a non-empty list")
            roles = []
        problems += _name_problems("role", roles)

        resources = raw.get("resources")
        if not isinstance(resources, dict) or not resources:
            problems.append("resources: expected a non-empty object")
            resources = {}
        problems += _name_problems("resource", list(resources))
        for name, actions in resources.items():
            if not isinstance(actions, list) or not actions:
                problems.append(f"resources.{name}: expected a non-empty list of actions")
            else:
                problems += _name_problems(f"action of {name}", actions)

        conditions = raw.get("conditions", {})
        if not isinstance(conditions, dict):
            problems.append("conditions: expected an object")
            conditions = {}
        problems += _name_problems("condition", list(conditions))
        for name, body in conditions.items():
            if not isinstance(body, dict) or not isinstance(body.get("type"), str):
                problems.append(f"conditions.{name}: expected an object with a 'type'")

        ttl = raw.get("approval_ttl_seconds", {})
        if not isinstance(ttl, dict):
            problems.append("approval_ttl_seconds: expected an object")
            ttl = {}
        for role, seconds in ttl.items():
            if role not in roles:
                problems.append(f"approval_ttl_seconds: {role!r} is not a role")
            if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds <= 0:
                problems.append(f"approval_ttl_seconds.{role}: expected a positive number of seconds")

        levels, classifications = raw.get("levels"), raw.get("classifications")
        if levels is not None and not isinstance(levels, list):
            problems.append("levels: expected a list")
        if classifications is not None and not isinstance(classifications, dict):
            problems.append("classifications: expected an object")

        if problems:
            raise ConfigError("\n".join(problems))
        return cls(timezone, frozenset(roles),
                   {name: frozenset(actions) for name, actions in resources.items()},
                   conditions, ttl, levels, classifications)


def _name_problems(kind: str, names: list) -> list[str]:
    problems = []
    for name in names:
        if not isinstance(name, str) or not _NAME.match(name):
            problems.append(f"{kind} {name!r}: must be a lower-case identifier like 'avl_database'")
        elif name.upper() in KEYWORDS:
            problems.append(f"{kind} {name!r}: is a keyword of the policy language")
    if len(set(map(str, names))) != len(names):
        problems.append(f"{kind}: listed more than once")
    return problems


def check(program: Program, org: Organization) -> list[Diagnostic]:
    errors = []
    label_line: dict[str, int] = {}
    for p in program.policies:
        if p.policy_id is None:
            errors.append(_error("E201", "policy needs a label, e.g. 'AVL-001:'", p))
        elif p.policy_id in label_line:
            errors.append(_error(
                "E202", f"label {p.policy_id!r} is already used on line {label_line[p.policy_id]}", p))
        else:
            label_line[p.policy_id] = p.line
        errors += _check_policy(p, org)
    errors += _check_exclusive(program)
    return errors


def _check_exclusive(program: Program) -> list[Diagnostic]:
    """Restrictions that hold only while no second ALLOW covers the same action.

    Two kinds of policy rely on the default being deny:
      * APPROVAL BY: the approval rule applies only while its other conditions
        hold. Outside them, another ALLOW would grant the action with no approval.
      * ONLY WHEN <named condition>: the runtime has no "condition does not hold"
        test, so ONLY cannot become a deny rule.
    A second ALLOW for the same role, action and resource would bypass either
    one without any warning at run time, so it is a compile error.
    """
    errors = []
    for p in program.policies:
        named = [c.name for c in p.conditions if isinstance(c, NamedCondition)]
        approver = next((c.approver_role for c in p.conditions
                         if isinstance(c, ApprovalRequired)), None)
        if approver:
            why = f"requires approval by {approver}"
        elif p.only and named:
            why = f"says ONLY WHEN {', '.join(named)}"
        else:
            continue
        for q in program.policies:
            same_target = (q.subject, q.action, q.resource) == (p.subject, p.action, p.resource)
            if q is not p and q.effect is Effect.ALLOW and same_target:
                errors.append(_error(
                    "E213", f"{q.policy_id} also allows {p.action} {p.resource}, but {p.policy_id} "
                    f"{why}; a second ALLOW could bypass that, so merge the two policies", q))
    return errors


def _check_policy(p: Policy, org: Organization) -> list[Diagnostic]:
    errors = []
    if p.subject not in org.roles:
        errors.append(_error("E203", _unknown("role", p.subject, org.roles), p))
    if p.resource not in org.resources:
        errors.append(_error("E204", _unknown("resource", p.resource, org.resources), p))
    elif p.action not in org.resources[p.resource]:
        errors.append(_error(
            "E205", f"resource {p.resource!r} does not support action {p.action!r}", p))
    if p.only and p.effect is Effect.DENY:
        errors.append(_error("E206", "ONLY WHEN is only meaningful on ALLOW", p))

    times = [c for c in p.conditions if isinstance(c, TimeBetween)]
    if len(times) > 1:
        errors.append(_error("E207", "at most one TIME condition per policy", times[1]))
    for t in times:
        invalid = [x for x in (t.start, t.end) if x.hour > 23 or x.minute > 59]
        for x in invalid:
            errors.append(_error("E208", f"{x.hour}:{x.minute:02d} is not a valid time", x))
        if not invalid and (t.start.hour, t.start.minute) >= (t.end.hour, t.end.minute):
            errors.append(_error(
                "E209", f"time window {t.start}-{t.end} is empty or crosses midnight", t))

    approvals = [c for c in p.conditions if isinstance(c, ApprovalRequired)]
    if len(approvals) > 1:
        errors.append(_error("E211", "at most one APPROVAL BY per policy", approvals[1]))
    for a in approvals:
        if p.effect is Effect.DENY:
            errors.append(_error("E212", "APPROVAL BY is only meaningful on ALLOW", a))
        if a.approver_role not in org.roles:
            errors.append(_error("E210", _unknown("approver role", a.approver_role, org.roles), a))
        elif a.approver_role not in org.approval_ttl:
            errors.append(_error(
                "E215", f"no approval_ttl_seconds for {a.approver_role!r} in the organization file", a))

    for c in p.conditions:
        if isinstance(c, NamedCondition) and c.name not in org.conditions:
            errors.append(_error("E214", _unknown("condition", c.name, org.conditions), c))
    return errors


def _unknown(kind: str, name: str, known) -> str:
    message = f"unknown {kind} {name!r}"
    if name.lower() in known:
        message += f" (did you mean {name.lower()!r}?)"
    return message


def _error(code: str, message: str, node) -> Diagnostic:
    return Diagnostic(code, message, node.line, node.column)
