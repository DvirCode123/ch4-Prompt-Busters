"""Static analysis of the lowered rules: dead, narrowed and redundant policies.

Runtime semantics assumed here: deny overrides allow, default is deny.
A rule's time condition is treated as a set of minutes of the day, which makes
"overlaps" and "is contained in" plain set operations.
"""
from __future__ import annotations

from functools import lru_cache
from itertools import combinations

from .diagnostics import Diagnostic, Severity
from .ir import Approval, Rule, TimeWindow

DAY = frozenset(range(24 * 60))
Target = tuple[str, str, str]   # (role, action, resource)


def analyze(rules: list[Rule]) -> list[Diagnostic]:
    found: dict[tuple, Diagnostic] = {}

    def warn(code, subject: Rule, other: Rule, text: str):
        s, o = subject.source, other.source
        key = (code, s.policy_id, o.policy_id)
        found.setdefault(key, Diagnostic(
            code, f"{s.policy_id} {text.format(other=o.policy_id)}",
            s.line, s.column, Severity.WARNING))

    for a, b in combinations(rules, 2):
        if a.source.policy_id == b.source.policy_id or _target(a) != _target(b):
            continue
        if a.effect == b.effect:
            if _covers(a, b):
                warn("W303", b, a, "is redundant: {other} already covers it")
            elif _covers(b, a):
                warn("W303", a, b, "is redundant: {other} already covers it")
            continue
        allow, deny = (a, b) if a.effect == "allow" else (b, a)
        if _covers(deny, allow):
            warn("W301", allow, deny, "never takes effect: {other} denies everything it allows")
        elif shared := _overlap(allow, deny):
            warn("W302", allow, deny, "is overridden by {other} during " + format_ranges(shared))
    return list(found.values())


def matching(rules: list[Rule], target: Target, minute: int, approved_by=()) -> list[Rule]:
    """The rules that apply to one request. `approved_by` is the set of roles that approved it."""
    return [r for r in rules
            if _target(r) == target and minute in minutes(r)
            and all((role in approved_by) == given for role, given in approvals(r).items())]


def decide(rules: list[Rule], target: Target, minute: int, approved_by=()) -> str:
    effects = {r.effect for r in matching(rules, target, minute, approved_by)}
    return "allow" if effects == {"allow"} else "deny"


def _target(r: Rule) -> Target:
    return r.source.subject, r.source.action, r.source.resource


@lru_cache(maxsize=None)
def minutes(r: Rule) -> frozenset[int]:
    result = DAY
    for c in r.conditions:
        if isinstance(c, TimeWindow):
            window = frozenset(range(to_minutes(c.start), to_minutes(c.end)))
            result &= window if c.inside else DAY - window
    return result


def approvals(r: Rule) -> dict[str, bool]:
    return {c.role: c.given for c in r.conditions if isinstance(c, Approval)}


def _covers(big: Rule, small: Rule) -> bool:
    """Every request that matches `small` also matches `big`."""
    return (minutes(small) <= minutes(big)
            and approvals(big).items() <= approvals(small).items())


def _overlap(a: Rule, b: Rule) -> frozenset[int]:
    """Minutes of the day in which one request can match both rules."""
    pa, pb = approvals(a), approvals(b)
    if any(pa[role] != pb[role] for role in pa.keys() & pb.keys()):
        return frozenset()
    return minutes(a) & minutes(b)


def to_minutes(hhmm: str) -> int:
    hours, mins = hhmm.split(":")
    return int(hours) * 60 + int(mins)


def format_time(minute: int) -> str:
    return f"{minute // 60:02d}:{minute % 60:02d}"


def format_ranges(minute_set: frozenset[int]) -> str:
    spans, start, previous = [], None, None
    for m in sorted(minute_set):
        if start is None:
            start = m
        elif m != previous + 1:
            spans.append((start, previous + 1))
            start = m
        previous = m
    spans.append((start, previous + 1))
    return ", ".join(f"{format_time(s)}-{format_time(e)}" for s, e in spans)
