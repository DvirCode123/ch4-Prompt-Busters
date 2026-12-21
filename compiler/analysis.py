"""Static analysis of the lowered rules: dead, overridden and redundant rules.

Runtime semantics assumed here: deny overrides allow, default is deny.
A rule's time condition is treated as a set of minutes of the day, which makes
"overlaps" and "is contained in" plain set operations.

W301 (never takes effect) is exact. W302 (partly overridden) and W303
(redundant) compare two rules at a time, so they miss an allow rule that is
only redundant because several others cover it together.
"""
from __future__ import annotations

from functools import lru_cache
from itertools import combinations

from .diagnostics import Diagnostic, Severity
from .ir import Approval, Rule, TimeWindow

DAY = frozenset(range(24 * 60))
Target = tuple[str, str, str]   # (role, action, resource)


def analyze(rules: list[Rule]) -> list[Diagnostic]:
    """Warnings name generated rules (AVL-001-B), not whole policies: with ONLY
    WHEN one policy becomes several rules and they can fare differently."""
    warnings = []

    def warn(code: str, subject: Rule, text: str):
        warnings.append(Diagnostic(code, f"{subject.id} {text}", subject.source.line,
                                   subject.source.column, Severity.WARNING))

    by_target: dict[Target, list[Rule]] = {}
    for r in rules:
        by_target.setdefault(_target(r), []).append(r)

    for own in by_target.values():
        dead = set()
        for allow in own:
            if allow.effect == "allow" and (blockers := _blockers(allow, own)):
                dead.add(allow)
                ids = ", ".join(d.id for d in blockers)
                verb = "denies" if len(blockers) == 1 else "together deny"
                warn("W301", allow, f"never takes effect: {ids} {verb} everything it allows")

        for a, b in combinations(own, 2):
            if a.source.policy_id == b.source.policy_id:
                continue
            if a.effect == b.effect:
                if _covers(a, b):
                    warn("W303", b, f"is redundant: {a.id} already covers it")
                elif _covers(b, a):
                    warn("W303", a, f"is redundant: {b.id} already covers it")
                continue
            allow, deny = (a, b) if a.effect == "allow" else (b, a)
            if allow not in dead and (shared := _overlap(allow, deny)):
                # Say under which approvals the override happens; without this a
                # conditional override reads as an unconditional one.
                needs = {**approvals(allow), **approvals(deny)}
                when = "".join(f" {'with' if given else 'without'} approval by {role}"
                               for role, given in sorted(needs.items()))
                warn("W302", allow, f"is overridden by {deny.id} during {format_ranges(shared)}{when}")
    return warnings


def _blockers(allow: Rule, own: list[Rule]) -> list[Rule]:
    """The deny rules that leave `allow` nothing to grant; empty if some request gets through.

    This check is exact, not pairwise: it also finds an allow rule that no single
    deny rule covers but several cover together.
    """
    denies = [d for d in own if d.effect == "deny"]
    for approved_by in approver_sets(own):
        if not _applies(allow, approved_by):
            continue
        blocked = frozenset().union(*(minutes(d) for d in denies if _applies(d, approved_by)))
        if minutes(allow) - blocked:
            return []
    return [d for d in denies if _overlap(allow, d)]


def approver_sets(rules: list[Rule]):
    """Every combination of the approver roles these rules mention, smallest first."""
    roles = sorted({role for r in rules for role in approvals(r)})
    for size in range(len(roles) + 1):
        yield from combinations(roles, size)


def _applies(r: Rule, approved_by) -> bool:
    return all((role in approved_by) == given for role, given in approvals(r).items())


def matching(rules: list[Rule], target: Target, minute: int, approved_by=()) -> list[Rule]:
    """The rules that apply to one request. `approved_by` is the set of roles that approved it."""
    return [r for r in rules
            if _target(r) == target and minute in minutes(r) and _applies(r, approved_by)]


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
