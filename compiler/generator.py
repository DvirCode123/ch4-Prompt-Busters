"""Backend: IR rules -> the JSON document the enforcer loads, plus the trace.

The output follows the enforcer's contract (schema 1.1, see
enforcer_and_agent/.../docs/GROUP1_policy_contract.md). Its loader rejects any
field or condition type it does not know, so nothing extra is written here.
"""
from __future__ import annotations

from .ir import Named, Rule, TimeWindow
from .semantic import Organization


def emit(rules: list[Rule], org: Organization, source: str) -> dict:
    text = {entry["source_policy"]: entry["text"] for entry in trace(rules, source)}
    policy = {
        "schema_version": "1.1",
        "default_effect": "deny",
        "combining_algorithm": "deny_overrides",
    }
    if org.levels is not None:
        policy["levels"] = org.levels
    if org.classifications is not None:
        policy["classifications"] = org.classifications
    policy["rules"] = [_rule(r, org, text[r.source.policy_id]) for r in rules]
    return policy


def _rule(r: Rule, org: Organization, source_text: str) -> dict:
    out = {
        "id": r.id,
        "source_policy": r.source.policy_id,
        "source_text": source_text,
        "effect": r.effect,
        "subject_role": r.source.subject,
        "action": r.source.action,
        "resource": r.source.resource,
    }
    if r.conditions:
        out["conditions"] = [_condition(c, org) for c in r.conditions]
    if r.approver is not None:
        out["approval"] = {"approver_role": r.approver,
                           "ttl_seconds": org.approval_ttl[r.approver]}
    return out


def _condition(c, org: Organization) -> dict:
    if isinstance(c, TimeWindow):
        kind = "time_range" if c.inside else "outside_time_range"
        return {"type": kind, "start": c.start, "end": c.end, "timezone": org.timezone}
    if isinstance(c, Named):
        return dict(org.conditions[c.name])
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
