import pytest

from compiler.parser import parse
from compiler.semantic import check


def codes(src, org):
    return [d.code for d in check(parse(src), org)]


def test_valid_policy_has_no_errors(org):
    assert codes("P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00", org) == []


@pytest.mark.parametrize("src, code", [
    ("ALLOW minion TO read avl_database", "E201"),
    ("P1: ALLOW minion TO read avl_database\nP1: DENY minion TO write avl_database", "E202"),
    ("P1: ALLOW banana TO read avl_database", "E203"),
    ("P1: ALLOW minion TO read unknown_db", "E204"),
    ("P1: ALLOW minion TO fly avl_database", "E205"),
    ("P1: DENY minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00", "E206"),
    ("P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 12:00 "
     "AND TIME BETWEEN 10:00 AND 18:00", "E207"),
    ("P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 29:00 AND 18:00", "E208"),
    ("P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 22:00 AND 06:00", "E209"),
    ("P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 08:00", "E209"),
    ("P1: ALLOW minion TO read avl_database WHEN APPROVAL BY nobody", "E210"),
    ("P1: ALLOW minion TO read avl_database WHEN APPROVAL BY supervisor "
     "AND APPROVAL BY supervisor", "E211"),
])
def test_each_error(src, code, org):
    assert codes(src, org) == [code]


def test_wrong_case_is_rejected_with_a_hint(org):
    (d,) = check(parse("P1: DENY Minion TO read avl_database"), org)
    assert d.code == "E203" and "did you mean 'minion'" in d.message


def test_all_errors_are_reported_together(org):
    src = "P1: ALLOW banana TO fly avl_database WHEN TIME BETWEEN 29:00 AND 18:00"
    assert codes(src, org) == ["E203", "E205", "E208"]
