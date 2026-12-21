"""Generate allow/deny test cases for the runtime from the compiled rules.

For every time window the cases sit on both sides of both edges (07:59, 08:00,
17:59, 18:00), once for each combination of approvals. The expected decision
comes from the IR, so a runtime that disagrees with a case does not enforce
the policy that was compiled.
"""
from __future__ import annotations

from .analysis import approver_sets, decide, format_time, matching, to_minutes
from .ir import Rule, TimeWindow
from .report import targets
from .semantic import Organization

NOON = 12 * 60


def generate_tests(rules: list[Rule], org: Organization) -> list[dict]:
    cases = []
    for target in targets(org):
        own = [r for r in rules if (r.source.subject, r.source.action, r.source.resource) == target]
        for minute in _interesting_minutes(own):
            for approved_by in approver_sets(own):
                applied = matching(own, target, minute, approved_by)
                expected = decide(own, target, minute, approved_by)
                role, action, resource = target
                cases.append({
                    "id": f"T{len(cases) + 1:03d}",
                    "request": {"role": role, "action": action, "resource": resource},
                    "context": {"time": format_time(minute), "approved_by": list(approved_by)},
                    "expected": expected,
                    # The rules that decide the outcome; empty means "denied by default".
                    "because": [r.id for r in applied if r.effect == expected],
                })
    return cases


def _interesting_minutes(rules: list[Rule]) -> list[int]:
    edges = set()
    for r in rules:
        for c in r.conditions:
            if isinstance(c, TimeWindow):
                start, end = to_minutes(c.start), to_minutes(c.end)
                edges |= {start - 1, start, end - 1, end}
    return sorted(m for m in edges if 0 <= m < 24 * 60) or [NOON]
