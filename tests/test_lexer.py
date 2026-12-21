"""Lexer tests: tokens, positions, keywords, comments, lexical errors."""
from compiler.lexer import Lexer, TokenType as T


def lex(src):
    lx = Lexer(src)
    return lx.tokenize(), lx.diagnostics


def types(src):
    return [t.type for t in lex(src)[0]]


def test_empty_source_gives_only_eof():
    toks, diags = lex("")
    assert [t.type for t in toks] == [T.EOF] and not diags


def test_all_keywords_recognised_case_insensitively():
    src = "allow DENY To when ONLY time Between and approval BY"
    assert types(src) == [T.ALLOW, T.DENY, T.TO, T.WHEN, T.ONLY, T.TIME,
                          T.BETWEEN, T.AND, T.APPROVAL, T.BY, T.EOF]


def test_identifier_keeps_case_and_allows_underscore_hyphen_digits():
    toks, _ = lex("Avl_DB-2 _x")
    assert [(t.type, t.text) for t in toks[:2]] == [(T.IDENT, "Avl_DB-2"), (T.IDENT, "_x")]


def test_keyword_prefix_is_still_an_identifier():
    # "allowed" starts with "allow" but is not the keyword
    assert types("allowed") == [T.IDENT, T.EOF]


def test_time_literals_one_and_two_digit_hour():
    toks, diags = lex("8:00 08:30 23:59")
    assert [t.text for t in toks[:3]] == ["8:00", "08:30", "23:59"] and not diags


def test_malformed_times_are_errors():
    for bad in ("8:5", "08:00:30", "08:00x"):
        _, diags = lex(bad)
        assert diags, bad


def test_colon_token_for_labels():
    assert types("AVL-001:") == [T.IDENT, T.COLON, T.EOF]


def test_comments_and_whitespace_produce_no_tokens():
    assert types("# only a comment\n   \t\n") == [T.EOF]
    assert types("allow # trailing\n deny") == [T.ALLOW, T.DENY, T.EOF]


def test_token_positions_single_and_multi_line():
    toks, _ = lex("ALLOW minion")
    assert (toks[0].line, toks[0].column) == (1, 1)
    assert (toks[1].line, toks[1].column) == (1, 7)
    assert (toks[2].line, toks[2].column) == (1, 13)     # EOF just after the text
    toks, _ = lex("ALLOW\n  minion")
    assert (toks[1].line, toks[1].column) == (2, 3)


def test_comment_line_counts_towards_line_numbers():
    toks, _ = lex("# c\nALLOW")
    assert (toks[0].line, toks[0].column) == (2, 1)


def test_crlf_line_endings():
    toks, _ = lex("ALLOW\r\nDENY")
    assert (toks[1].type, toks[1].line, toks[1].column) == (T.DENY, 2, 1)


def test_unexpected_character_reported_and_lexing_continues():
    toks, diags = lex("ALLOW @ minion")
    assert [d.code for d in diags] == ["E001"]
    assert (diags[0].line, diags[0].column) == (1, 7)
    assert [t.type for t in toks] == [T.ALLOW, T.IDENT, T.EOF]


def test_multiple_lexical_errors_all_reported():
    _, diags = lex("@ allow $\n%")
    assert [(d.line, d.column) for d in diags] == [(1, 1), (1, 9), (2, 1)]


def test_semicolon_is_not_part_of_the_language():
    _, diags = lex("ALLOW a TO b c;")
    assert [d.code for d in diags] == ["E001"]


def test_token_str():
    toks, _ = lex("allow minion")
    assert str(toks[0]) == "ALLOW('allow')" and str(toks[2]) == "EOF"