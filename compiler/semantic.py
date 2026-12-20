"""Semantic checks: does every policy make sense for this organization?"""
from __future__ import annotations

import json
from dataclasses import dataclass

from .ast import ApprovalRequired, Effect, Policy, Program, TimeBetween
from .diagnostics import Diagnostic


@dataclass(frozen=True)
class Organization:
    timezone: str
    roles: frozenset[str]
    resources: dict[str, frozenset[str]]   # resource -> actions it supports

    @classmethod
    def load(cls, path) -> Organization:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        resources = {name: frozenset(actions) for name, actions in raw["resources"].items()}
        return cls(raw["timezone"], frozenset(raw["roles"]), resources)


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

    approvers = set()
    for c in p.conditions:
        if not isinstance(c, ApprovalRequired):
            continue
        if c.approver_role not in org.roles:
            errors.append(_error("E210", _unknown("approver role", c.approver_role, org.roles), c))
        if c.approver_role in approvers:
            errors.append(_error("E211", f"approval by {c.approver_role!r} is listed twice", c))
        approvers.add(c.approver_role)
    return errors


def _unknown(kind: str, name: str, known) -> str:
    message = f"unknown {kind} {name!r}"
    if name.lower() in known:
        message += f" (did you mean {name.lower()!r}?)"
    return message


def _error(code: str, message: str, node) -> Diagnostic:
    return Diagnostic(code, message, node.line, node.column)
