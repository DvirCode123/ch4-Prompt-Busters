from compiler.pipeline import compile_policy
from tests.reference_runtime import decide

SOURCE = """
AVL-001: ALLOW minion TO read file ONLY WHEN task_active AND resource_in_task
AVL-002: ALLOW minion TO submit company_form
         ONLY WHEN task_active AND TIME BETWEEN 08:00 AND 18:00
AVL-003: ALLOW minion TO open armory
         WHEN task_active AND TIME BETWEEN 08:00 AND 18:00 AND APPROVAL BY armory_manager
"""


def table(result):
    return {tuple(line.split()[:3]): " ".join(line.split()[3:]) for line in result.permissions}


def test_permissions_table_says_what_the_policy_grants(org):
    rows = table(compile_policy(SOURCE, org))
    assert rows[("minion", "read", "file")] == "always when resource_in_task, task_active"
    assert rows[("minion", "submit", "company_form")] == "08:00-18:00 when task_active"
    assert rows[("minion", "open", "armory")] == (
        "08:00-18:00 when task_active with approval by armory_manager")
    assert rows[("minion", "send", "file")] == "never (no policy)"
    assert rows[("armory_manager", "open", "armory")] == "never (no policy)"


def test_permissions_table_shows_a_translation_that_flipped_the_meaning(org):
    # "Minions must never send files", mistranslated as ALLOW.
    rows = table(compile_policy("P1: ALLOW minion TO send file", org))
    assert rows[("minion", "send", "file")] == "always"


def test_cases_cover_both_sides_of_every_edge(org):
    cases = compile_policy(SOURCE, org).tests
    on_mission = {c["context"]["time"]: c["expected"] for c in cases
                  if c["request"]["resource"] == "company_form"
                  and c["context"]["conditions"] == ["task_active"]}
    assert on_mission == {"07:59": "deny", "08:00": "allow", "17:59": "allow", "18:00": "deny"}


def test_cases_name_the_rule_that_decides(org):
    cases = compile_policy(SOURCE, org).tests

    def case(resource, time, conditions):
        return next(c for c in cases if c["request"]["resource"] == resource
                    and c["context"] == {"time": time, "conditions": conditions})

    gru = case("armory", "08:00", ["task_active"])
    assert gru["expected"] == "require_approval" and gru["because"] == ["AVL-003-A"]

    after_hours = case("company_form", "18:00", ["task_active"])
    assert after_hours["expected"] == "deny" and after_hours["because"] == ["AVL-002-B"]

    no_mission = case("file", "12:00", [])
    assert no_mission["expected"] == "deny" and no_mission["because"] == []


def test_emitted_json_agrees_with_every_generated_case(org):
    # The cases are computed from the IR, the decision here from policy.json.
    # They only agree if the generator wrote the rules down correctly.
    result = compile_policy(SOURCE, org)
    for case in result.tests:
        holding = [org.conditions[name] for name in case["context"]["conditions"]]
        got = decide(result.policy, **case["request"], time=case["context"]["time"], holding=holding)
        assert got == case["expected"], case
