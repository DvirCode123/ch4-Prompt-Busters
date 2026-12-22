import json

import pytest

from compiler.semantic import ConfigError, Organization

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


RUNTIME = {
    "conditions": {"task_active": {"type": "task_active"}},
    "approval_ttl_seconds": {"supervisor": 600},
    "levels": ["default", "admin"],
    "classifications": {"secret": "admin"},
}


def test_runtime_vocabulary_loads():
    org = Organization.from_dict({**VALID, **RUNTIME})
    assert org.conditions == {"task_active": {"type": "task_active"}}
    assert org.approval_ttl == {"supervisor": 600}
    assert org.levels == ["default", "admin"]


@pytest.mark.parametrize("change, expected", [
    ({"conditions": ["task_active"]}, "conditions: expected an object"),
    ({"conditions": {"Task Active": {"type": "task_active"}}}, "condition 'Task Active'"),
    ({"conditions": {"approval": {"type": "x"}}}, "is a keyword"),
    ({"conditions": {"task_active": "yes"}}, "expected an object with a 'type'"),
    ({"approval_ttl_seconds": {"wizard": 600}}, "'wizard' is not a role"),
    ({"approval_ttl_seconds": {"supervisor": 0}}, "positive number of seconds"),
    ({"approval_ttl_seconds": {"supervisor": "10 min"}}, "positive number of seconds"),
    ({"levels": "admin"}, "levels: expected a list"),
    ({"classifications": ["secret"]}, "classifications: expected an object"),
])
def test_bad_runtime_vocabulary_is_rejected(change, expected):
    with pytest.raises(ConfigError, match=expected):
        Organization.from_dict({**VALID, **RUNTIME, **change})
