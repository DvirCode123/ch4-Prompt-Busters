"""What the compiled policy really grants, in words a person can check.

This is the review step for a policy that was translated by an LLM: the
compiler can tell that a rule is well-formed, not that it says what was meant.
"""
from __future__ import annotations

from .analysis import DAY, STRENGTH, fact_sets, format_ranges, matching, target
from .ir import Rule
from .semantic import Organization


def targets(org: Organization):
    for role in sorted(org.roles):
        for resource in sorted(org.resources):
            for action in sorted(org.resources[resource]):
                yield role, action, resource


def effective_permissions(rules: list[Rule], org: Organization) -> list[str]:
    lines = []
    for goal in targets(org):
        own = [r for r in rules if target(r) == goal]
        lines.append("  ".join(f"{part:<16}" for part in goal) + _when(own, goal))
    return lines


def _when(rules: list[Rule], goal) -> str:
    if not rules:
        return "never (no policy)"
    granted, seen = [], []
    for true_facts in fact_sets(rules):
        # minutes of the day, split by what the runtime would answer
        outcome: dict[str, set[int]] = {}
        for minute in DAY:
            applied = matching(rules, goal, minute, true_facts)
            effect = next((e for e in STRENGTH if any(r.effect == e for r in applied)), "deny")
            if effect == "require_approval":
                roles = sorted({r.approver for r in applied if r.effect == effect})
                effect = "with approval by " + " and ".join(roles)
            if effect != "deny":
                outcome.setdefault(effect, set()).add(minute)
        # Skip a combination that adds nothing over one that needs fewer conditions.
        if outcome and outcome not in seen:
            for effect, minute_set in sorted(outcome.items()):
                when = "always" if minute_set == DAY else format_ranges(frozenset(minute_set))
                if true_facts:
                    when += " when " + ", ".join(true_facts)
                if effect != "allow":
                    when += " " + effect
                granted.append(when)
        seen.append(outcome)
    return "; ".join(granted) or "never"
