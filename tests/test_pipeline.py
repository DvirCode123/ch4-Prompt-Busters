import pytest

from compiler.diagnostics import CompilationError
from compiler.pipeline import compile_policy

SOURCE = """
AVL-001: ALLOW minion TO read avl_database
         ONLY WHEN TIME BETWEEN 08:00 AND 18:00
AVL-002: ALLOW minion TO withdraw shrink_ray
         ONLY WHEN APPROVAL BY supervisor AND TIME BETWEEN 08:00 AND 18:00
"""


def decide(policy, role, action, resource, time, approved_by=()):
    """Tiny reference runtime: deny overrides allow, default deny."""
    def holds(c):
        kind = c["type"]
        if kind == "all":
            return all(holds(x) for x in c["conditions"])
        if kind in ("time_range", "outside_time_range"):
            return (c["start"] <= time < c["end"]) == (kind == "time_range")
        if kind in ("approval", "no_approval"):
            return (c["approver_role"] in approved_by) == (kind == "approval")
        raise ValueError(kind)

    effects = {r["effect"] for r in policy["rules"]
               if (r["subject_role"], r["action"], r["resource"]) == (role, action, resource)
               and ("condition" not in r or holds(r["condition"]))}
    return "allow" if effects == {"allow"} else "deny"


def test_output_matches_the_contract_agreed_between_teams(org):
    policy = compile_policy(SOURCE, org).policy
    assert policy["rules"][:2] == [
        {"id": "AVL-001-A", "effect": "allow", "subject_role": "minion",
         "action": "read", "resource": "avl_database",
         "condition": {"type": "time_range", "start": "08:00", "end": "18:00",
                       "timezone": "Asia/Jerusalem"}},
        {"id": "AVL-001-B", "effect": "deny", "subject_role": "minion",
         "action": "read", "resource": "avl_database",
         "condition": {"type": "outside_time_range", "start": "08:00", "end": "18:00",
                       "timezone": "Asia/Jerusalem"}},
    ]
    assert {k: v for k, v in policy.items() if k != "rules"} == {
        "schema_version": "1.0", "default_effect": "deny",
        "combining_algorithm": "deny_overrides"}


@pytest.mark.parametrize("time, expected", [
    ("07:59", "deny"), ("08:00", "allow"), ("17:59", "allow"), ("18:00", "deny"), ("23:00", "deny"),
])
def test_time_window_boundaries(time, expected, org):
    policy = compile_policy(SOURCE, org).policy
    assert decide(policy, "minion", "read", "avl_database", time) == expected


@pytest.mark.parametrize("time, approved_by, expected", [
    ("10:00", ("supervisor",), "allow"),
    ("10:00", (), "deny"),                 # Gru asks, nobody approved
    ("23:00", ("supervisor",), "deny"),    # approved, but after hours
])
def test_approval_and_time_are_both_required(time, approved_by, expected, org):
    policy = compile_policy(SOURCE, org).policy
    assert decide(policy, "minion", "withdraw", "shrink_ray", time, approved_by) == expected


def test_anything_not_mentioned_is_denied(org):
    policy = compile_policy(SOURCE, org).policy
    assert decide(policy, "minion", "write", "avl_database", "10:00") == "deny"
    assert decide(policy, "supervisor", "read", "avl_database", "10:00") == "deny"


def test_trace_links_each_rule_back_to_its_source_line(org):
    first, second = compile_policy(SOURCE, org).trace
    assert first == {
        "source_policy": "AVL-001", "line": 2,
        "text": "AVL-001: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00",
        "transformation": "allow_only", "rules": ["AVL-001-A", "AVL-001-B"]}
    assert second["rules"] == ["AVL-002-A", "AVL-002-B", "AVL-002-C"]


def test_output_is_deterministic(org):
    assert compile_policy(SOURCE, org) == compile_policy(SOURCE, org)


@pytest.mark.parametrize("src", [
    "AVL-001: ALLOW minion TO read",                        # syntax error
    "AVL-001: ALLOW gru TO read avl_database",              # unknown role
])
def test_any_error_stops_the_compilation(src, org):
    with pytest.raises(CompilationError):
        compile_policy(src, org)
