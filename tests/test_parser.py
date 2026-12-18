import pytest

from compiler.ast import ApprovalRequired, Effect, TimeBetween, TimeOfDay
from compiler.diagnostics import CompilationError
from compiler.lexer import Lexer, TokenType
from compiler.parser import parse, parse_with_diagnostics

BASIC = """
ALLOW minion TO read avl_database
WHEN time BETWEEN 08:00 AND 18:00
"""


def test_lexer_tokens():
    toks = [t.type for t in Lexer(BASIC).tokenize()]
    assert toks == [
        TokenType.ALLOW, TokenType.IDENT, TokenType.TO, TokenType.IDENT, TokenType.IDENT,
        TokenType.WHEN, TokenType.TIME, TokenType.BETWEEN, TokenType.TIME_LITERAL,
        TokenType.AND, TokenType.TIME_LITERAL, TokenType.EOF]


def test_basic_policy():
    (p,) = parse(BASIC).policies
    assert p.effect is Effect.ALLOW
    assert (p.subject, p.action, p.resource) == ("minion", "read", "avl_database")
    (c,) = p.conditions
    assert isinstance(c, TimeBetween)
    assert (c.start.hour, c.start.minute, c.end.hour, c.end.minute) == (8, 0, 18, 0)
    assert (p.line, c.line) == (2, 3)
    assert not p.only


def test_case_insensitive_keywords_and_comments():
    src = "# comment\nallow Minion to Read db  # trailing\n"
    (p,) = parse(src).policies
    assert p.subject == "Minion" and p.resource == "db" and p.conditions == ()


def test_labels_only_and_multiple_conditions():
    src = """
    AVL-001: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00
    AVL-002: DENY minion TO write avl_database
    ALLOW minion TO modify avl_database WHEN APPROVAL BY security_officer AND TIME BETWEEN 08:00 AND 12:00
    """
    p1, p2, p3 = parse(src).policies
    assert p1.policy_id == "AVL-001" and p1.only
    assert p2.effect is Effect.DENY and p2.policy_id == "AVL-002"
    assert p3.conditions[0] == ApprovalRequired("security_officer", p3.conditions[0].line, p3.conditions[0].column)
    assert len(p3.conditions) == 2


def test_out_of_range_time_is_not_a_syntax_error():
    (p,) = parse("ALLOW minion TO read db WHEN TIME BETWEEN 29:00 AND 18:00").policies
    assert p.conditions[0].start.hour == 29  # semantic analysis must reject this


@pytest.mark.parametrize("src", [
    "ALLOW minion read db",                          # missing TO
    "ALLOW minion TO read",                          # missing resource
    "minion TO read db",                             # no effect
    "ALLOW minion TO read db WHEN",                  # dangling WHEN
    "ALLOW minion TO read db ONLY",                  # ONLY without WHEN
    "ALLOW minion TO read db WHEN TIME BETWEEN 08:00 18:00",
    "ALLOW minion TO read db WHEN weather IS sunny",
    "ALLOW minion TO read db @",                     # bad character
])
def test_bad_input_fails_closed(src):
    with pytest.raises(CompilationError):
        parse(src)


def test_error_recovery_reports_multiple_errors_with_positions():
    src = "ALLOW minion read db\nDENY minion TO read db\nALLOW minion TO\n"
    program, diags = parse_with_diagnostics(src)
    assert [d.line for d in diags] == [1, 4]  # 2nd error is at end of input
    assert len(program.policies) == 1            # the good DENY still parsed


def test_empty_source_is_empty_program():
    assert parse("  # nothing\n").policies == ()