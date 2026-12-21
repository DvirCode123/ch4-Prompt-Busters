import pytest

from compiler.semantic import Organization


@pytest.fixture
def org():
    return Organization(
        timezone="Asia/Jerusalem",
        roles=frozenset({"minion", "supervisor"}),
        resources={
            "avl_database": frozenset({"read", "write"}),
            "shrink_ray": frozenset({"withdraw"}),
        },
    )
