"""End-to-end English translation and compilation tests."""

import json

import pytest

from compiler import Organization, compile_policy

from compiler.translation import (
    BadResponseError,
    InvalidTranslationError,
    LLMNotConfiguredError,
    TranslationRejected,
    compile_english,
)


class FakeProvider:
    def __init__(self, response):
        self.response = response
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        return self.response


@pytest.fixture
def org():
    return Organization.from_dict({
        "timezone": "Asia/Jerusalem",
        "roles": ["minion", "supervisor"],
        "resources": {
            "avl_database": ["read", "write"],
        },
    })


def response(dsl):
    return json.dumps({
        "status": "ok",
        "dsl": dsl,
        "issues": [],
    })


GOOD_DSL = """
AVL-001: ALLOW minion TO read avl_database
ONLY WHEN TIME BETWEEN 08:00 AND 18:00
""".strip()


def test_english_to_compiled_policy(org):
    provider = FakeProvider(response(GOOD_DSL))

    result = compile_english(
        "Minions may read the database only from 8 to 18.",
        org,
        provider,
    )

    assert result.dsl == GOOD_DSL
    assert provider.calls == 1

    rules = result.compiled.policy["rules"]

    assert len(rules) == 2
    assert rules[0]["effect"] == "allow"
    assert rules[1]["effect"] == "deny"

    assert (
        rules[1]["conditions"][0]["type"]
        == "outside_time_range"
    )


def test_english_and_dsl_use_same_compiler(org):
    provider = FakeProvider(response(GOOD_DSL))

    translated = compile_english(
        "Example English policy.",
        org,
        provider,
    )

    direct = compile_policy(GOOD_DSL, org)

    assert translated.compiled == direct


@pytest.mark.parametrize("dsl", [
    # Missing policy label
    "ALLOW minion TO read avl_database",

    # Invalid time
    """
    AVL-001: ALLOW minion TO read avl_database
    WHEN TIME BETWEEN 25:00 AND 27:00
    """,

    # Invalid ONLY WHEN
    """
    AVL-001: DENY minion TO read avl_database
    ONLY WHEN APPROVAL BY supervisor
    """,

    # Duplicate policy labels
    """
    AVL-001: ALLOW minion TO read avl_database
    AVL-001: DENY minion TO write avl_database
    """,
])
def test_generated_dsl_requires_full_semantic_validation(
    org,
    dsl,
):
    provider = FakeProvider(response(dsl))

    with pytest.raises(InvalidTranslationError):
        compile_english(
            "Example English policy.",
            org,
            provider,
        )


def test_english_requires_configured_llm(
    org,
    monkeypatch,
):
    for name in (
        "LLM_API_KEY",
        "LLM_MODEL",
        "LLM_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)

    with pytest.raises(LLMNotConfiguredError):
        compile_english(
            "Minions may read the database.",
            org,
        )


def test_dsl_does_not_require_llm(org, monkeypatch):
    for name in (
        "LLM_API_KEY",
        "LLM_MODEL",
        "LLM_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)

    result = compile_policy(GOOD_DSL, org)

    assert len(result.policy["rules"]) == 2


def test_unresolved_translation_is_rejected(org):
    provider = FakeProvider(json.dumps({
        "status": "ambiguous",
        "dsl": "",
        "issues": ["The time restriction is unclear."],
    }))

    with pytest.raises(TranslationRejected):
        compile_english(
            "Minions may access the database when necessary.",
            org,
            provider,
        )


def test_ok_with_unresolved_issues_is_rejected(org):
    provider = FakeProvider(json.dumps({
        "status": "ok",
        "dsl": GOOD_DSL,
        "issues": ["A restriction was omitted."],
    }))

    with pytest.raises(BadResponseError):
        compile_english(
            "Example English policy.",
            org,
            provider,
        )


def test_compilation_does_not_write_files(
    org,
    tmp_path,
    monkeypatch,
):
    monkeypatch.chdir(tmp_path)

    provider = FakeProvider(response(GOOD_DSL))

    compile_english(
        "Example English policy.",
        org,
        provider,
    )

    assert list(tmp_path.iterdir()) == []