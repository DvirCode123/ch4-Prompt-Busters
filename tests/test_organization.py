import json

import pytest

from compiler.ir import lower
from compiler.parser import parse
from compiler.semantic import ConfigError, Organization, check

VALID = {
    "timezone": "Asia/Jerusalem",
    "roles": ["minion", "supervisor"],
    "resources": {"avl_database": ["read", "write"]},
}


def test_valid_organization_loads():
    org = Organization.from_dict(VALID)
    assert org.roles == {"minion", "supervisor"}
    assert org.resources == {"avl_database": {"read", "write"}}


@pytest.mark.parametrize("change, expected", [
    ({"timezone": "Mars/Olympus"}, "timezone"),
    ({"timezone": None}, "timezone"),
    ({"roles": "minion"}, "roles: expected a non-empty list"),
    ({"roles": []}, "roles: expected a non-empty list"),
    ({"roles": ["minion", 7]}, "role 7"),
    ({"roles": ["Minion"]}, "role 'Minion'"),              # the DSL side is lower-case
    ({"roles": ["evil minion"]}, "role 'evil minion'"),    # not one identifier
    ({"roles": ["time"]}, "is a keyword"),                 # could never be written in a policy
    ({"roles": ["minion", "minion"]}, "listed more than once"),
    ({"resources": {}}, "resources: expected a non-empty object"),
    ({"resources": {"avl database": ["read"]}}, "resource 'avl database'"),
    ({"resources": {"avl_database": []}}, "expected a non-empty list of actions"),
    ({"resources": {"avl_database": ["Read!"]}}, "action of avl_database 'Read!'"),
])
def test_bad_organization_is_rejected(change, expected):
    with pytest.raises(ConfigError, match=expected):
        Organization.from_dict({**VALID, **change})


def test_all_problems_are_reported_together():
    with pytest.raises(ConfigError) as e:
        Organization.from_dict({"timezone": "nowhere", "roles": [], "resources": {}})
    assert len(str(e.value).splitlines()) == 3


def test_unreadable_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError):
        Organization.load(tmp_path / "missing.json")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    with pytest.raises(ConfigError):
        Organization.load(broken)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(VALID))
    assert Organization.load(good).timezone == "Asia/Jerusalem"


def too_many_conditions():
    roles = [f"role_{i}" for i in range(26)]
    src = "P1: ALLOW minion TO read avl_database ONLY WHEN " + " AND ".join(
        f"APPROVAL BY {r}" for r in roles)
    org = Organization("Asia/Jerusalem", frozenset(["minion", *roles]),
                       {"avl_database": frozenset({"read"})})
    return parse(src), org


def test_more_conditions_than_deny_rule_ids_is_an_error():
    program, org = too_many_conditions()
    assert [d.code for d in check(program, org)] == ["E212"]


def test_lowering_refuses_to_drop_a_condition():
    # Backstop for callers that skip the semantic check: no silent truncation.
    program, _ = too_many_conditions()
    with pytest.raises(ValueError):
        lower(program)
