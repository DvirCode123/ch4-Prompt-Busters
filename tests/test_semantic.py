import pytest

from compiler.parser import parse
from compiler.semantic import check


def codes(src, org):
    return [d.code for d in check(parse(src), org)]


def test_valid_policies_have_no_errors(org):
    assert codes("""
        P1: ALLOW minion TO read file ONLY WHEN task_active AND resource_in_task
        P2: ALLOW minion TO open armory WHEN task_active
            AND TIME BETWEEN 08:00 AND 18:00 AND APPROVAL BY armory_manager
    """, org) == []


@pytest.mark.parametrize("src, code", [
    ("ALLOW minion TO read file", "E201"),
    ("P1: ALLOW minion TO read file\nP1: DENY minion TO send file", "E202"),
    ("P1: ALLOW banana TO read file", "E203"),
    ("P1: ALLOW minion TO read unknown_db", "E204"),
    ("P1: ALLOW minion TO fly file", "E205"),
    ("P1: DENY minion TO read file ONLY WHEN TIME BETWEEN 08:00 AND 18:00", "E206"),
    ("P1: ALLOW minion TO read file WHEN TIME BETWEEN 08:00 AND 12:00 "
     "AND TIME BETWEEN 10:00 AND 18:00", "E207"),
    ("P1: ALLOW minion TO read file WHEN TIME BETWEEN 29:00 AND 18:00", "E208"),
    ("P1: ALLOW minion TO read file WHEN TIME BETWEEN 22:00 AND 06:00", "E209"),
    ("P1: ALLOW minion TO read file WHEN TIME BETWEEN 08:00 AND 08:00", "E209"),
    ("P1: ALLOW minion TO open armory WHEN APPROVAL BY nobody", "E210"),
    ("P1: ALLOW minion TO open armory WHEN APPROVAL BY armory_manager "
     "AND APPROVAL BY armory_manager", "E211"),
    ("P1: DENY minion TO open armory WHEN APPROVAL BY armory_manager", "E212"),
    ("P1: ALLOW minion TO read file WHEN mission_active", "E214"),
    ("P1: ALLOW minion TO open armory WHEN APPROVAL BY minion", "E215"),   # a role, but no ttl
])
def test_each_error(src, code, org):
    assert codes(src, org) == [code]


def test_only_when_named_condition_must_be_the_only_allow(org):
    # P1 says "only when on a mission". The runtime cannot deny "not on a mission",
    # so P2 would quietly let a minion read files at night without a mission.
    src = """
        P1: ALLOW minion TO read file ONLY WHEN task_active
        P2: ALLOW minion TO read file WHEN TIME BETWEEN 20:00 AND 22:00
    """
    (d,) = check(parse(src), org)
    assert d.code == "E213" and d.line == 3

    # A DENY next to it is fine, and so is an ALLOW for another action.
    assert codes("""
        P1: ALLOW minion TO read file ONLY WHEN task_active
        P2: DENY minion TO read file WHEN TIME BETWEEN 20:00 AND 22:00
        P3: ALLOW minion TO send file WHEN task_active
    """, org) == []


@pytest.mark.parametrize("second", [
    "P2: ALLOW minion TO open armory",                                    # at any time
    "P2: ALLOW minion TO open armory WHEN TIME BETWEEN 20:00 AND 22:00",  # outside P1's window
    "P2: ALLOW minion TO open armory WHEN task_active",
])
def test_no_allow_may_stand_next_to_an_approval_requirement(second, org):
    # Outside 08:00-18:00 the approval rule does not apply, so P2 alone would
    # open the armory with no approval at all.
    first = "P1: ALLOW minion TO open armory WHEN TIME BETWEEN 08:00 AND 18:00 AND APPROVAL BY armory_manager\n"
    (d,) = check(parse(first + second), org)
    assert d.code == "E213" and "requires approval by armory_manager" in d.message

    # A DENY next to it only restricts further, so it is fine.
    assert codes(first + "P2: DENY minion TO open armory WHEN TIME BETWEEN 12:00 AND 13:00", org) == []


def test_wrong_case_is_rejected_with_a_hint(org):
    (d,) = check(parse("P1: DENY Minion TO read file"), org)
    assert d.code == "E203" and "did you mean 'minion'" in d.message


def test_all_errors_are_reported_together(org):
    src = "P1: ALLOW banana TO fly file WHEN TIME BETWEEN 29:00 AND 18:00"
    assert codes(src, org) == ["E203", "E205", "E208"]
