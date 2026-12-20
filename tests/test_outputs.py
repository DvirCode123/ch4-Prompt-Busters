from compiler.pipeline import compile_policy
from tests.reference_runtime import decide

SOURCE = """
AVL-001: ALLOW minion TO read avl_database
         ONLY WHEN TIME BETWEEN 08:00 AND 18:00
AVL-002: ALLOW minion TO withdraw shrink_ray
         ONLY WHEN APPROVAL BY supervisor AND TIME BETWEEN 08:00 AND 18:00
"""


def test_permissions_table_says_what_the_policy_grants(org):
    table = {tuple(line.split()[:3]): " ".join(line.split()[3:])
             for line in compile_policy(SOURCE, org).permissions}
    assert table[("minion", "read", "avl_database")] == "08:00-18:00"
    assert table[("minion", "withdraw", "shrink_ray")] == "08:00-18:00 with approval by supervisor"
    assert table[("minion", "write", "avl_database")] == "never (no policy)"
    assert table[("supervisor", "withdraw", "shrink_ray")] == "never (no policy)"


def test_permissions_table_shows_a_translation_that_flipped_the_meaning(org):
    # "Minions must never write to the database", mistranslated as ALLOW.
    (line,) = [l for l in compile_policy("P1: ALLOW minion TO write avl_database", org).permissions
               if l.split()[:2] == ["minion", "write"]]
    assert line.split()[3:] == ["always"]


def test_cases_cover_both_sides_of_every_edge(org):
    cases = compile_policy(SOURCE, org).tests
    read = {c["context"]["time"]: c["expected"] for c in cases
            if c["request"] == {"role": "minion", "action": "read", "resource": "avl_database"}}
    assert read == {"07:59": "deny", "08:00": "allow", "17:59": "allow", "18:00": "deny"}


def test_cases_name_the_rule_that_decides(org):
    cases = {c["id"]: c for c in compile_policy(SOURCE, org).tests}
    gru = next(c for c in cases.values()
               if c["request"]["action"] == "withdraw"
               and c["context"] == {"time": "08:00", "approved_by": []})
    assert gru["expected"] == "deny" and gru["because"] == ["AVL-002-B"]

    unmentioned = next(c for c in cases.values() if c["request"]["action"] == "write")
    assert unmentioned["expected"] == "deny" and unmentioned["because"] == []


def test_emitted_json_agrees_with_every_generated_case(org):
    # The cases are computed from the IR, the decision here from policy.json.
    # They only agree if the generator wrote the rules down correctly.
    result = compile_policy(SOURCE, org)
    for case in result.tests:
        got = decide(result.policy, **case["request"], **case["context"])
        assert got == case["expected"], case
