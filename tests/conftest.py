import pytest

from compiler.semantic import Organization


@pytest.fixture
def org():
    return Organization.from_dict({
        "timezone": "Asia/Jerusalem",
        "roles": ["minion", "armory_manager"],
        "resources": {
            "file": ["read", "send"],
            "company_form": ["submit"],
            "armory": ["open"],
        },
        "conditions": {
            "task_active": {"type": "task_active"},
            "resource_in_task": {"type": "resource_in_task"},
        },
        "approval_ttl_seconds": {"armory_manager": 600},
    })
