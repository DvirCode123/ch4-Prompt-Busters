"""Static analysis of the lowered rules: dead, overridden and redundant rules.

Runtime semantics assumed here: deny beats require_approval beats allow, and the
default is deny. A rule's time condition is treated as a set of minutes of the
day, and its named conditions as a set of facts that must be true, which makes
"overlaps" and "is contained in" plain set operations.

W301 (never takes effect) is exact. W302 and W303 compare two rules at a time,
so they miss a rule that several others cover only together. An ALLOW next to an
approval rule never reaches this stage: semantic check E213 rejects it.
"""
from __future__ import annotations

from functools import lru_cache
from itertools import combinations

from .diagnostics import Diagnostic, Severity
from .ir import Named, Rule, TimeWindow

DAY = frozenset(range(24 * 60))
STRENGTH = ("deny", "require_approval", "allow")   # strongest first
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
        by_target.setdefault(target(r), []).append(r)

    for own in by_target.values():
        dead = set()
        for grant in own:
            if grant.effect != "deny" and (blockers := _blockers(grant, own)):
                dead.add(grant)
                ids = ", ".join(d.id for d in blockers)
                verb = "denies" if len(blockers) == 1 else "together deny"
                warn("W301", grant, f"never takes effect: {ids} {verb} everything it covers")

        for a, b in combinations(own, 2):
            if a.source.policy_id == b.source.policy_id:
                continue
            shared = minutes(a) & minutes(b)
            # Say which conditions the overlap needs; without this a conditional
            # override reads as an unconditional one.
            when = "".join(f" when {name}" for name in sorted(facts(a) | facts(b)))
            if a.effect == b.effect:
                if a.approver == b.approver and _covers(a, b):
                    warn("W303", b, f"is redundant: {a.id} already covers it")
                elif a.approver == b.approver and _covers(b, a):
                    warn("W303", a, f"is redundant: {b.id} already covers it")
            elif shared and "deny" in (a.effect, b.effect):
                grant, deny = (a, b) if b.effect == "deny" else (b, a)
                if grant not in dead:
                    warn("W302", grant, f"is overridden by {deny.id} during {format_ranges(shared)}{when}")
    return warnings


def _blockers(grant: Rule, own: list[Rule]) -> list[Rule]:
    """The deny rules that leave `grant` nothing to cover; empty if some request gets through.

    This check is exact, not pairwise: it also finds a rule that no single deny
    rule covers but several cover together.
    """
    denies = [d for d in own if d.effect == "deny"]
    for true_facts in fact_sets(own):
        if not facts(grant) <= set(true_facts):
            continue
        blocked = frozenset().union(*(minutes(d) for d in denies if facts(d) <= set(true_facts)))
        if minutes(grant) - blocked:
            return []
    return [d for d in denies if minutes(grant) & minutes(d)]


def fact_sets(rules: list[Rule]):
    """Every combination of the named conditions these rules mention, smallest first."""
    names = sorted({name for r in rules for name in facts(r)})
    for size in range(len(names) + 1):
        yield from combinations(names, size)


def matching(rules: list[Rule], goal: Target, minute: int, true_facts=()) -> list[Rule]:
    """The rules that apply to one request. `true_facts` are the named conditions that hold."""
    return [r for r in rules
            if target(r) == goal and minute in minutes(r) and facts(r) <= set(true_facts)]


def decide(rules: list[Rule], goal: Target, minute: int, true_facts=()) -> str:
    effects = {r.effect for r in matching(rules, goal, minute, true_facts)}
    return next((e for e in STRENGTH if e in effects), "deny")


def target(r: Rule) -> Target:
    return r.source.subject, r.source.action, r.source.resource


@lru_cache(maxsize=None)
def minutes(r: Rule) -> frozenset[int]:
    result = DAY
    for c in r.conditions:
        if isinstance(c, TimeWindow):
            window = frozenset(range(to_minutes(c.start), to_minutes(c.end)))
            result &= window if c.inside else DAY - window
    return result


def facts(r: Rule) -> frozenset[str]:
    return frozenset(c.name for c in r.conditions if isinstance(c, Named))


def _covers(big: Rule, small: Rule) -> bool:
    """Every request that matches `small` also matches `big`."""
    return minutes(small) <= minutes(big) and facts(big) <= facts(small)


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
