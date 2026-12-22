"""The compiled policy must load in the real enforcer, not only in our reference runtime."""
import json
import sys
from pathlib import Path

import pytest

from compiler.pipeline import compile_policy
from compiler.semantic import Organization

ROOT = Path(__file__).resolve().parents[1]
ENFORCER = ROOT / "enforcer_and_agent" / "final last version" / "avl"


@pytest.fixture
def enforcer_loader():
    if not ENFORCER.is_dir():
        pytest.skip("enforcer sources are not in this checkout")
    sys.path.insert(0, str(ENFORCER))
    try:
        from policy_engine.loader import parse_policy
        yield parse_policy
    finally:
        sys.path.remove(str(ENFORCER))


def compile_project_policy():
    org = Organization.load(ROOT / "config" / "organization.json")
    source = (ROOT / "policies" / "avl.policy").read_text(encoding="utf-8")
    return compile_policy(source, org)


def test_project_policy_is_accepted_by_the_enforcer(enforcer_loader):
    result = compile_project_policy()

    assert result.warnings == []
    loaded = enforcer_loader(result.policy)     # raises PolicyLoadError on any unknown field or type
    assert [r.id for r in loaded.rules] == [r["id"] for r in result.policy["rules"]]
    assert {r.effect.name for r in loaded.rules} == {"ALLOW", "DENY", "REQUIRE_APPROVAL"}


def test_the_enforcer_loads_exactly_what_the_compiler_produces():
    # The policy file the enforcer starts with must be compiler output, not a
    # hand-edited copy. After changing policies/avl.policy, regenerate it:
    #   python -m compiler policies/avl.policy
    #   cp compiled/policy.json "enforcer_and_agent/final last version/avl/policies/avl_demo_policy.json"
    deployed = ENFORCER / "policies" / "avl_demo_policy.json"
    if not deployed.is_file():
        pytest.skip("enforcer sources are not in this checkout")
    assert json.loads(deployed.read_text(encoding="utf-8")) == compile_project_policy().policy
