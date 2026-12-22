import pytest

from compiler.diagnostics import CompilationError
from compiler.pipeline import compile_policy
from tests.reference_runtime import decide

SOURCE = """
AVL-001: ALLOW minion TO read file
         ONLY WHEN task_active AND resource_in_task
AVL-002: ALLOW minion TO submit company_form
         ONLY WHEN task_active AND TIME BETWEEN 08:00 AND 18:00
AVL-003: ALLOW minion TO open armory
         WHEN task_active AND TIME BETWEEN 08:00 AND 18:00 AND APPROVAL BY armory_manager
"""
TASK = {"type": "task_active"}
IN_TASK = {"type": "resource_in_task"}
TIME = {"start": "08:00", "end": "18:00", "timezone": "Asia/Jerusalem"}


def test_output_follows_the_enforcer_contract(org):
    policy = compile_policy(SOURCE, org).policy
    assert {k: v for k, v in policy.items() if k != "rules"} == {
        "schema_version": "1.1", "default_effect": "deny",
        "combining_algorithm": "deny_overrides"}

    rules = {r["id"]: r for r in policy["rules"]}
    assert list(rules) == ["AVL-001-A", "AVL-002-A", "AVL-002-B", "AVL-003-A"]

    assert rules["AVL-001-A"] == {
        "id": "AVL-001-A", "source_policy": "AVL-001",
        "source_text": "AVL-001: ALLOW minion TO read file ONLY WHEN task_active AND resource_in_task",
        "effect": "allow", "subject_role": "minion", "action": "read", "resource": "file",
        "conditions": [TASK, IN_TASK]}

    # ONLY WHEN with a time window: allow inside it, deny outside it.
    assert rules["AVL-002-A"]["conditions"] == [TASK, {"type": "time_range", **TIME}]
    assert rules["AVL-002-B"]["effect"] == "deny"
    assert rules["AVL-002-B"]["conditions"] == [{"type": "outside_time_range", **TIME}]

    # APPROVAL BY is not a condition: the rule becomes require_approval.
    armory = rules["AVL-003-A"]
    assert armory["effect"] == "require_approval"
    assert armory["conditions"] == [TASK, {"type": "time_range", **TIME}]
    assert armory["approval"] == {"approver_role": "armory_manager", "ttl_seconds": 600}


def test_levels_and_classifications_are_passed_through(org):
    from dataclasses import replace
    org = replace(org, levels=["default", "admin"], classifications={"secret": "admin"})
    policy = compile_policy(SOURCE, org).policy
    assert policy["levels"] == ["default", "admin"]
    assert policy["classifications"] == {"secret": "admin"}
    assert list(policy)[-1] == "rules"


@pytest.mark.parametrize("time, expected", [
    ("07:59", "deny"), ("08:00", "allow"), ("17:59", "allow"), ("18:00", "deny"), ("23:00", "deny"),
])
def test_time_window_boundaries(time, expected, org):
    policy = compile_policy(SOURCE, org).policy
    assert decide(policy, "minion", "submit", "company_form", time, [TASK]) == expected


@pytest.mark.parametrize("time, holding, expected", [
    ("10:00", [TASK], "require_approval"),   # the runtime must now find a valid approval
    ("10:00", [], "deny"),                   # not on a mission
    ("23:00", [TASK], "deny"),               # after hours, approval or not
])
def test_armory_needs_a_mission_working_hours_and_an_approval(time, holding, expected, org):
    policy = compile_policy(SOURCE, org).policy
    assert decide(policy, "minion", "open", "armory", time, holding) == expected


def test_anything_not_mentioned_is_denied(org):
    policy = compile_policy(SOURCE, org).policy
    assert decide(policy, "minion", "send", "file", "10:00", [TASK, IN_TASK]) == "deny"
    assert decide(policy, "armory_manager", "read", "file", "10:00", [TASK, IN_TASK]) == "deny"


def test_trace_links_each_rule_back_to_its_source_line(org):
    first, second, third = compile_policy(SOURCE, org).trace
    assert first == {
        "source_policy": "AVL-001", "line": 2,
        "text": "AVL-001: ALLOW minion TO read file ONLY WHEN task_active AND resource_in_task",
        "transformation": "allow_only", "rules": ["AVL-001-A"]}
    assert second["rules"] == ["AVL-002-A", "AVL-002-B"]
    assert third["transformation"] == "allow" and third["rules"] == ["AVL-003-A"]


def test_output_is_deterministic(org):
    assert compile_policy(SOURCE, org) == compile_policy(SOURCE, org)


@pytest.mark.parametrize("src", [
    "AVL-001: ALLOW minion TO read",               # syntax error
    "AVL-001: ALLOW gru TO read file",             # unknown role
    "AVL-001: ALLOW minion TO read file WHEN on_a_mission",   # unknown condition
])
def test_any_error_stops_the_compilation(src, org):
    with pytest.raises(CompilationError):
        compile_policy(src, org)
