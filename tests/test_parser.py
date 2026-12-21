"""Parser + AST tests: valid policies, every error code, recovery, immutability."""
import dataclasses

import pytest

from compiler.ast import (ApprovalRequired, Effect, Policy, TimeBetween,
                          TimeOfDay)
from compiler.diagnostics import CompilationError, Diagnostic, Severity
from compiler.lexer import Lexer, TokenType
from compiler.parser import parse, parse_with_diagnostics

BASIC = """
ALLOW minion TO read avl_database
WHEN time BETWEEN 08:00 AND 18:00
"""


# ---------- valid input ----------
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
    assert not p.only and p.policy_id is None


def test_policy_without_conditions():
    (p,) = parse("ALLOW minion TO read db").policies
    assert p.conditions == () and not p.only


def test_deny_policy_with_condition():
    (p,) = parse("DENY minion TO read db WHEN TIME BETWEEN 22:00 AND 23:00").policies
    assert p.effect is Effect.DENY and len(p.conditions) == 1


def test_case_insensitive_keywords_and_comments():
    src = "# comment\nallow Minion to Read db  # trailing\n"
    (p,) = parse(src).policies
    assert p.subject == "Minion" and p.action == "Read" and p.resource == "db"


def test_labels_only_and_multiple_conditions():
    src = """
    AVL-001: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00
    AVL-002: DENY minion TO write avl_database
    ALLOW minion TO modify avl_database WHEN APPROVAL BY security_officer AND TIME BETWEEN 08:00 AND 12:00
    """
    p1, p2, p3 = parse(src).policies
    assert p1.policy_id == "AVL-001" and p1.only
    assert p2.effect is Effect.DENY and p2.policy_id == "AVL-002"
    assert isinstance(p3.conditions[0], ApprovalRequired)
    assert p3.conditions[0].approver_role == "security_officer"
    assert isinstance(p3.conditions[1], TimeBetween)


def test_and_inside_between_does_not_end_the_condition_list():
    src = "ALLOW a TO b c WHEN TIME BETWEEN 08:00 AND 18:00 AND APPROVAL BY boss AND TIME BETWEEN 09:00 AND 10:00"
    (p,) = parse(src).policies
    assert [type(c) for c in p.conditions] == [TimeBetween, ApprovalRequired, TimeBetween]


def test_policies_keep_source_order():
    src = "ALLOW a TO r x\nDENY b TO w y\nALLOW c TO d z"
    assert [p.subject for p in parse(src).policies] == ["a", "b", "c"]


def test_policy_spread_over_many_lines():
    src = "ALLOW\n  minion\n  TO\n  read\n  db\n  WHEN\n  TIME BETWEEN 08:00\n  AND 18:00"
    (p,) = parse(src).policies
    assert p.resource == "db" and len(p.conditions) == 1


def test_one_digit_hour():
    (p,) = parse("ALLOW a TO b c WHEN TIME BETWEEN 8:00 AND 9:30").policies
    assert str(p.conditions[0].start) == "08:00" and str(p.conditions[0].end) == "09:30"


def test_out_of_range_time_is_not_a_syntax_error():
    (p,) = parse("ALLOW minion TO read db WHEN TIME BETWEEN 29:00 AND 18:00").policies
    assert p.conditions[0].start.hour == 29  # semantic analysis must reject this


def test_empty_and_comment_only_source():
    assert parse("").policies == ()
    assert parse("  # nothing\n").policies == ()


def test_policy_positions():
    p1, p2 = parse("ALLOW a TO b c\n  DENY a TO b c").policies
    assert (p1.line, p1.column) == (1, 1)
    assert (p2.line, p2.column) == (2, 3)


# ---------- AST ----------
def test_time_of_day_str_pads_zeros():
    assert str(TimeOfDay(8, 5)) == "08:05"


def test_policy_defaults():
    p = Policy(Effect.ALLOW, "a", "b", "c")
    assert p.conditions == () and p.only is False and p.policy_id is None


# ---------- errors: fail closed ----------
@pytest.mark.parametrize("src", [
    "ALLOW minion read db",                          # missing TO
    "ALLOW minion TO read",                          # missing resource
    "ALLOW minion TO",                               # missing action + resource
    "ALLOW TO read db",                              # missing subject
    "minion TO read db",                             # no effect
    "ALLOW minion TO read db WHEN",                  # dangling WHEN
    "ALLOW minion TO read db ONLY",                  # ONLY without WHEN
    "ALLOW minion TO read db WHEN TIME BETWEEN 08:00 18:00",   # missing AND
    "ALLOW minion TO read db WHEN TIME 08:00 AND 18:00",       # missing BETWEEN
    "ALLOW minion TO read db WHEN TIME BETWEEN 08:00 AND",     # missing end time
    "ALLOW minion TO read db WHEN TIME BETWEEN 08:00 AND 18:00 AND",  # dangling AND
    "ALLOW minion TO read db WHEN APPROVAL security_officer",  # missing BY
    "ALLOW minion TO read db WHEN APPROVAL BY",                # missing role
    "ALLOW minion TO read db WHEN weather IS sunny",
    "ALLOW minion TO read db @",                     # bad character
    "ALLOW minion TO read db;",                      # semicolons not supported
    "ALLOW minion TO read db WHEN TIME BETWEEN 8:5 AND 18:00", # malformed time
    "ALLOW allow TO read db",                        # keyword used as a name
    "just some words",
])
def test_bad_input_fails_closed(src):
    with pytest.raises(CompilationError):
        parse(src)


def _codes(src):
    return [d.code for d in parse_with_diagnostics(src)[1]]


def test_error_codes():
    assert _codes("ALLOW minion read db") == ["E101"]
    assert _codes("foo bar") == ["E102"]
    assert _codes("ALLOW a TO b c ONLY") == ["E103"]
    assert _codes("ALLOW a TO b c WHEN") == ["E104"]
    assert _codes("ALLOW a TO b c @") == ["E001"]


def test_error_message_and_position_of_e101():
    _, (d,) = parse_with_diagnostics("ALLOW minion read db")
    assert (d.line, d.column) == (1, 14)
    assert "'TO'" in d.message and "'read'" in d.message


def test_label_without_policy_is_an_error():
    assert _codes("AVL-001:") == ["E102"]


# ---------- error recovery ----------
def test_error_recovery_reports_multiple_errors_with_positions():
    src = "ALLOW minion read db\nDENY minion TO read db\nALLOW minion TO\n"
    program, diags = parse_with_diagnostics(src)
    assert [d.line for d in diags] == [1, 4]      # 2nd error is at end of input
    assert len(program.policies) == 1             # the good DENY still parsed


def test_policy_keyword_that_caused_the_error_starts_the_next_policy():
    # The error is AT the DENY token; DENY must not be swallowed by recovery.
    program, diags = parse_with_diagnostics("ALLOW minion TO\nDENY minion TO read db")
    assert len(diags) == 1 and diags[0].line == 2
    assert [p.effect for p in program.policies] == [Effect.DENY]


def test_repeated_keywords_terminate_and_report_each():
    _, diags = parse_with_diagnostics("ALLOW ALLOW ALLOW")
    assert len(diags) == 3


def test_garbage_between_valid_policies_is_skipped():
    src = "ALLOW a TO b c\n!!! garbage here\nDENY a TO b c"
    program, diags = parse_with_diagnostics(src)
    assert [p.effect for p in program.policies] == [Effect.ALLOW, Effect.DENY]
    assert diags and all(d.code in ("E001", "E102") for d in diags)


def test_diagnostics_are_sorted_by_position():
    _, diags = parse_with_diagnostics("ALLOW a read b\nDENY a TO b c @\n")
    assert [(d.line, d.column) for d in diags] == sorted((d.line, d.column) for d in diags)


def test_parse_with_diagnostics_never_raises():
    program, diags = parse_with_diagnostics("@@@ ::: ALLOW")
    assert diags and program.policies == ()


# ---------- diagnostics ----------
def test_diagnostic_str_format():
    d = Diagnostic("E101", "Expected 'TO', found 'read'", 2, 5)
    assert str(d) == "[ERROR] E101 at line 2, col 5: Expected 'TO', found 'read'"
    assert d.severity is Severity.ERROR


def test_compilation_error_carries_all_diagnostics():
    with pytest.raises(CompilationError) as exc:
        parse("ALLOW a read b\nDENY x")
    assert len(exc.value.diagnostics) == 2
    assert "E101" in str(exc.value)