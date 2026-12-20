"""Backend: IR rules -> the JSON document the runtime loads, plus the trace."""
from __future__ import annotations

from .ir import Approval, Condition, Rule, TimeWindow


def emit(rules: list[Rule], timezone: str) -> dict:
    return {
        "schema_version": "1.0",
        "default_effect": "deny",
        "combining_algorithm": "deny_overrides",
        "rules": [_rule(r, timezone) for r in rules],
    }


def _rule(r: Rule, timezone: str) -> dict:
    out = {
        "id": r.id,
        "effect": r.effect,
        "subject_role": r.source.subject,
        "action": r.source.action,
        "resource": r.source.resource,
    }
    conditions = [_condition(c, timezone) for c in r.conditions]
    if len(conditions) == 1:
        out["condition"] = conditions[0]
    elif conditions:
        out["condition"] = {"type": "all", "conditions": conditions}
    return out


def _condition(c: Condition, timezone: str) -> dict:
    if isinstance(c, TimeWindow):
        kind = "time_range" if c.inside else "outside_time_range"
        return {"type": kind, "start": c.start, "end": c.end, "timezone": timezone}
    if isinstance(c, Approval):
        kind = "approval" if c.given else "no_approval"
        # The approver is never the requester. Spelled out so that the rule the
        # runtime enforces is in the artifact and not only in a document.
        return {"type": kind, "approver_role": c.role, "allow_self_approval": False}
    raise TypeError(f"cannot emit condition: {c!r}")


def trace(rules: list[Rule], source: str) -> list[dict]:
    """For every source policy: where it was written and which rules it became."""
    lines = source.splitlines()
    starts = sorted({r.source.line for r in rules})
    entries: dict[str, dict] = {}
    for r in rules:
        p = r.source
        if p.policy_id not in entries:
            later = [s for s in starts if s > p.line]
            last = later[0] - 1 if later else len(lines)
            text = [l.strip() for l in lines[p.line - 1:last]]
            entries[p.policy_id] = {
                "source_policy": p.policy_id,
                "line": p.line,
                "text": " ".join(l for l in text if l and not l.startswith("#")),
                "transformation": "allow_only" if p.only else p.effect.value,
                "rules": [],
            }
        entries[p.policy_id]["rules"].append(r.id)
    return list(entries.values())
