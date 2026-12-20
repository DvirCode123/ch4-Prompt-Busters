"""What the compiled policy really grants, in words a person can check.

This is the review step for a policy that was translated by an LLM: the
compiler can tell that a rule is well-formed, not that it says what was meant.
"""
from __future__ import annotations

from itertools import combinations

from .analysis import DAY, approvals, decide, format_ranges
from .ir import Rule
from .semantic import Organization


def targets(org: Organization):
    for role in sorted(org.roles):
        for resource in sorted(org.resources):
            for action in sorted(org.resources[resource]):
                yield role, action, resource


def approver_sets(rules: list[Rule]):
    """Every combination of the approver roles these rules mention, smallest first."""
    roles = sorted({role for r in rules for role in approvals(r)})
    for size in range(len(roles) + 1):
        yield from combinations(roles, size)


def effective_permissions(rules: list[Rule], org: Organization) -> list[str]:
    lines = []
    for target in targets(org):
        own = [r for r in rules if (r.source.subject, r.source.action, r.source.resource) == target]
        lines.append("  ".join(f"{part:<18}" for part in target) + _when(own, target))
    return lines


def _when(rules: list[Rule], target) -> str:
    if not rules:
        return "never (no policy)"
    granted, seen = [], []
    for approved_by in approver_sets(rules):
        allowed = frozenset(m for m in DAY if decide(rules, target, m, approved_by) == "allow")
        # Skip a combination that adds nothing over one that needs fewer approvals.
        if allowed and not any(allowed <= earlier for earlier in seen):
            when = "always" if allowed == DAY else format_ranges(allowed)
            if approved_by:
                when += " with approval by " + " and ".join(approved_by)
            granted.append(when)
        seen.append(allowed)
    return "; ".join(granted) or "never"
