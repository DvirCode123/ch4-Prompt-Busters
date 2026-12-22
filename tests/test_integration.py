"""End-to-end tests for the public compiler API."""

import json
import os
import subprocess
import sys
from pathlib import Path
import pytest

from compiler import (
    Compiled,
    CompilationError,
    ConfigError,
    Organization,
    compile_policy,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


ORG_CONFIG = {
    "timezone": "Asia/Jerusalem",
    "roles": [
        "minion",
        "armory_manager",
        "security_officer",
    ],
    "resources": {
        "file": ["read", "decrypt", "send"],
        "company_form": ["submit"],
        "armory": ["open"],
    },
    "conditions": {
        "task_active": {"type": "task_active"},
        "resource_in_task": {"type": "resource_in_task"},
    },
    "approval_ttl_seconds": {"armory_manager": 600},
}


VALID_SOURCE = """
AVL-001: ALLOW minion TO read file
ONLY WHEN task_active AND resource_in_task

AVL-002: ALLOW minion TO open armory
ONLY WHEN TIME BETWEEN 08:00 AND 18:00
AND APPROVAL BY armory_manager

AVL-003: DENY minion TO send file
"""


@pytest.fixture
def org():
    return Organization.from_dict(ORG_CONFIG)


def test_public_compiler_api(org):
    result = compile_policy(VALID_SOURCE, org)

    assert isinstance(result, Compiled)

    assert result.policy["schema_version"] == "1.1"
    assert result.policy["default_effect"] == "deny"
    assert (
        result.policy["combining_algorithm"]
        == "deny_overrides"
    )

    assert len(result.policy["rules"]) == 4
    assert len(result.trace) == 3
    assert result.tests
    assert result.permissions


def test_only_when_lowering(org):
    source = """
    AVL-001: ALLOW minion TO open armory
    ONLY WHEN APPROVAL BY armory_manager
    AND TIME BETWEEN 08:00 AND 18:00
    """

    result = compile_policy(source, org)

    rules = {
        rule["id"]: rule
        for rule in result.policy["rules"]
    }

    assert len(rules) == 2

    gate = rules["AVL-001-A"]
    deny_time = rules["AVL-001-B"]

    # APPROVAL BY becomes the rule's effect, not a condition.
    assert gate["effect"] == "require_approval"
    assert gate["approval"] == {
        "approver_role": "armory_manager",
        "ttl_seconds": 600,
    }
    assert gate["conditions"] == [{
        "type": "time_range",
        "start": "08:00",
        "end": "18:00",
        "timezone": "Asia/Jerusalem",
    }]

    assert deny_time["effect"] == "deny"
    assert deny_time["conditions"] == [{
        "type": "outside_time_range",
        "start": "08:00",
        "end": "18:00",
        "timezone": "Asia/Jerusalem",
    }]


def test_compilation_is_deterministic(org):
    first = compile_policy(VALID_SOURCE, org)
    second = compile_policy(VALID_SOURCE, org)

    assert first == second


@pytest.mark.parametrize(
    "source",
    [
        # Lexical error
        "AVL-001: ALLOW @ minion TO read file",

        # Syntax error
        "AVL-001: ALLOW minion read file",

        # Unknown role
        "AVL-001: ALLOW unknown TO read file",

        # Unsupported action
        "AVL-001: ALLOW minion TO delete file",

        # Missing label
        "ALLOW minion TO read file",

        # Unknown runtime condition
        "AVL-001: ALLOW minion TO read file WHEN mission_is_fun",

        # Invalid time
        """
        AVL-001: ALLOW minion TO read file
        WHEN TIME BETWEEN 25:00 AND 26:00
        """,

        # Invalid ONLY WHEN
        """
        AVL-001: DENY minion TO read file
        ONLY WHEN TIME BETWEEN 08:00 AND 18:00
        """,
    ],
)
def test_invalid_source_is_rejected(org, source):
    with pytest.raises(CompilationError):
        compile_policy(source, org)


def test_invalid_organization_is_rejected():
    with pytest.raises(ConfigError):
        Organization.from_dict({
            **ORG_CONFIG,
            "timezone": "Invalid/Timezone",
        })


def test_trace_maps_generated_rules(org):
    result = compile_policy(VALID_SOURCE, org)

    entries = {
        entry["source_policy"]: entry
        for entry in result.trace
    }

    assert entries["AVL-001"]["rules"] == [
        "AVL-001-A",
    ]

    assert entries["AVL-002"]["rules"] == [
        "AVL-002-A",
        "AVL-002-B",
    ]

    assert entries["AVL-003"]["rules"] == [
        "AVL-003-A",
    ]


def test_compilation_without_llm(org, monkeypatch):
    for name in (
        "LLM_API_KEY",
        "LLM_MODEL",
        "LLM_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)

    result = compile_policy(VALID_SOURCE, org)

    assert result.policy["rules"]


def test_generated_approval_and_time_cases(org):
    result = compile_policy(VALID_SOURCE, org)

    cases = {
        case["context"]["time"]: case["expected"]

        for case in result.tests

        if case["request"] == {
            "role": "minion",
            "action": "open",
            "resource": "armory",
        }
    }

    # Inside the window the runtime must find an approval; outside it is denied.
    assert cases["07:59"] == "deny"
    assert cases["08:00"] == "require_approval"
    assert cases["17:59"] == "require_approval"
    assert cases["18:00"] == "deny"


def run_cli(source, org_path, output_dir):
    env = os.environ.copy()

    for name in (
        "LLM_API_KEY",
        "LLM_MODEL",
        "LLM_BASE_URL",
    ):
        env.pop(name, None)

    return subprocess.run(
        [
            sys.executable,
            "-m",
            "compiler",
            str(source),
            "--org",
            str(org_path),
            "--out",
            str(output_dir),
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )

def test_cli_creates_artifacts(tmp_path):
    source = tmp_path / "test.policy"
    org_path = tmp_path / "organization.json"
    output_dir = tmp_path / "compiled"

    source.write_text(VALID_SOURCE, encoding="utf-8")

    org_path.write_text(
        json.dumps(ORG_CONFIG),
        encoding="utf-8",
    )

    process = run_cli(source, org_path, output_dir)

    assert process.returncode == 0, process.stderr

    assert {p.name for p in output_dir.iterdir()} == {
        "policy.json",
        "trace.json",
        "tests.json",
        "permissions.txt",
    }

    policy = json.loads(
        (output_dir / "policy.json").read_text(
            encoding="utf-8"
        )
    )

    assert len(policy["rules"]) == 4


def test_failed_compilation_preserves_artifacts(tmp_path):
    source = tmp_path / "test.policy"
    org_path = tmp_path / "organization.json"
    output_dir = tmp_path / "compiled"

    org_path.write_text(
        json.dumps(ORG_CONFIG),
        encoding="utf-8",
    )

    source.write_text(VALID_SOURCE, encoding="utf-8")

    first = run_cli(source, org_path, output_dir)

    assert first.returncode == 0, first.stderr

    original_artifacts = {
        path.name: path.read_bytes()
        for path in output_dir.iterdir()
    }

    # Replace the valid source with invalid DSL.
    source.write_text(
        "ALLOW unknown TO delete database",
        encoding="utf-8",
    )

    second = run_cli(source, org_path, output_dir)

    assert second.returncode != 0

    current_artifacts = {
        path.name: path.read_bytes()
        for path in output_dir.iterdir()
    }

    assert original_artifacts == current_artifacts