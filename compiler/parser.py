"""Recursive-descent parser: tokens -> AST.

Grammar (EBNF):

    program    ::= policy*
    policy     ::= [ IDENT ":" ] effect IDENT "TO" IDENT IDENT [ [ "ONLY" ] "WHEN" condition ]
    effect     ::= "ALLOW" | "DENY"
    condition  ::= atom ( "AND" atom )*
    atom       ::= "TIME" "BETWEEN" TIME_LITERAL "AND" TIME_LITERAL
                 | "APPROVAL" "BY" IDENT
                 | IDENT                      (a runtime condition, e.g. task_active)

    (subject, action, resource are the three IDENTs, in that order)

Parser error codes:
    E101  expected a specific token (message says which)
    E102  a policy must start with ALLOW or DENY
    E103  ONLY must be followed by WHEN
    E104  expected a condition after WHEN / AND

Errors are collected, not raised one at a time: after a syntax error the
parser skips to the next ALLOW/DENY (or `LABEL:`) and keeps going.
The parser checks syntax only; it never looks at what the names mean.
"""
from __future__ import annotations

from .ast import (ApprovalRequired, Condition, Effect, NamedCondition, Policy,
                  Program, TimeBetween, TimeOfDay)
from .diagnostics import CompilationError, Diagnostic
from .lexer import Lexer, Token, TokenType


class _SyntaxError(Exception):
    """Internal: aborts the policy currently being parsed.

    Caught in parse_program(), which records `diag` and resynchronizes.
    Never leaks out of this module.
    """

    def __init__(self, diag: Diagnostic):
        self.diag = diag


class Parser:
    """Parses a token list (from Lexer.tokenize) into a Program.

    Usage:
        parser = Parser(tokens)
        program = parser.parse_program()
        parser.diagnostics            # syntax errors found (may be non-empty)
    """

    def __init__(self, tokens: list[Token]):
        """`tokens` must end with an EOF token (the lexer guarantees this)."""
        self.tokens = tokens
        self.pos = 0
        self.diagnostics: list[Diagnostic] = []

    # ---- token helpers ----
    @property
    def cur(self) -> Token:
        """The current (not yet consumed) token."""
        return self.tokens[self.pos]

    def _peek(self, n: int = 1) -> Token:
        """Look `n` tokens ahead without consuming; clamps to the EOF token."""
        return self.tokens[min(self.pos + n, len(self.tokens) - 1)]

    def _advance(self) -> Token:
        """Consume and return the current token. Never moves past EOF."""
        tok = self.cur
        if tok.type is not TokenType.EOF:
            self.pos += 1
        return tok

    def _expect(self, ttype: TokenType, what: str) -> Token:
        """Consume a token of type `ttype` or raise E101.

        Args:
            ttype: required token type.
            what: description for the error message, e.g. "'TO'".
        """
        if self.cur.type is not ttype:
            found = "end of input" if self.cur.type is TokenType.EOF else repr(self.cur.text)
            raise _SyntaxError(Diagnostic(
                "E101", f"Expected {what}, found {found}", self.cur.line, self.cur.column))
        return self._advance()

    # ---- grammar ----
    def parse_program(self) -> Program:
        """Parse every policy until EOF.

        On a syntax error the diagnostic is recorded and parsing continues at
        the next policy, so the returned Program holds all policies that were
        valid. Callers must check `self.diagnostics` before trusting it.
        """
        policies: list[Policy] = []
        while self.cur.type is not TokenType.EOF:
            start_pos = self.pos
            try:
                policies.append(self._policy())
            except _SyntaxError as e:
                self.diagnostics.append(e.diag)
                self._synchronize(start_pos)
        return Program(tuple(policies))

    def _at_policy_start(self) -> bool:
        """True if the current token can begin a policy (ALLOW, DENY or `LABEL:`)."""
        if self.cur.type in (TokenType.ALLOW, TokenType.DENY):
            return True
        return self.cur.type is TokenType.IDENT and self._peek().type is TokenType.COLON

    def _synchronize(self, start_pos: int) -> None:
        """Error recovery: skip tokens until the next possible policy start.

        Args:
            start_pos: token index where the failed policy began. If the
                failure consumed nothing we advance once, which guarantees the
                main loop always makes progress (no infinite loop). If it
                consumed something we do NOT skip, so a policy keyword that
                caused the error is parsed as the next policy.
        """
        if self.pos == start_pos:
            self._advance()
        while self.cur.type is not TokenType.EOF and not self._at_policy_start():
            self._advance()

    def _policy(self) -> Policy:
        """Parse one policy (see the grammar above). Raises _SyntaxError."""
        start = self.cur
        label = None
        # Optional label: IDENT ':'  (needs 2-token lookahead)
        if self.cur.type is TokenType.IDENT and self._peek().type is TokenType.COLON:
            label = self._advance().text
            self._advance()  # ':'

        if self.cur.type is TokenType.ALLOW:
            effect = Effect.ALLOW
        elif self.cur.type is TokenType.DENY:
            effect = Effect.DENY
        else:
            raise _SyntaxError(Diagnostic(
                "E102", "A policy must start with ALLOW or DENY",
                self.cur.line, self.cur.column))
        self._advance()

        subject = self._expect(TokenType.IDENT, "a role name").text
        self._expect(TokenType.TO, "'TO'")
        action = self._expect(TokenType.IDENT, "an action").text
        resource = self._expect(TokenType.IDENT, "a resource").text

        only = False
        conditions: list[Condition] = []
        if self.cur.type is TokenType.ONLY:
            only = True
            self._advance()
            if self.cur.type is not TokenType.WHEN:
                raise _SyntaxError(Diagnostic(
                    "E103", "'ONLY' must be followed by 'WHEN'",
                    self.cur.line, self.cur.column))
        if self.cur.type is TokenType.WHEN:
            self._advance()
            conditions.append(self._atom())
            while self.cur.type is TokenType.AND:   # `a AND b AND c`
                self._advance()
                conditions.append(self._atom())

        return Policy(effect, subject, action, resource, tuple(conditions),
                      only, label, start.line, start.column)

    def _atom(self) -> Condition:
        """Parse one condition: `TIME BETWEEN t AND t` or `APPROVAL BY role`.

        Note: the AND inside BETWEEN belongs to BETWEEN; a following AND
        starts the next condition.
        """
        tok = self.cur
        if tok.type is TokenType.TIME:
            self._advance()
            self._expect(TokenType.BETWEEN, "'BETWEEN'")
            t1 = self._time_literal()
            self._expect(TokenType.AND, "'AND'")
            t2 = self._time_literal()
            return TimeBetween(t1, t2, tok.line, tok.column)
        if tok.type is TokenType.APPROVAL:
            self._advance()
            self._expect(TokenType.BY, "'BY'")
            role = self._expect(TokenType.IDENT, "an approver role").text
            return ApprovalRequired(role, tok.line, tok.column)
        # A bare name is a runtime condition (e.g. task_active). `NAME:` is not:
        # that is the label of the next policy.
        if tok.type is TokenType.IDENT and self._peek().type is not TokenType.COLON:
            self._advance()
            return NamedCondition(tok.text, tok.line, tok.column)
        found = "end of input" if tok.type is TokenType.EOF else repr(tok.text)
        raise _SyntaxError(Diagnostic(
            "E104", f"Expected a condition (TIME BETWEEN ..., APPROVAL BY ... or a condition name), found {found}",
            tok.line, tok.column))

    def _time_literal(self) -> TimeOfDay:
        """Consume a TIME_LITERAL token and convert "HH:MM" to a TimeOfDay (no range check)."""
        tok = self._expect(TokenType.TIME_LITERAL, "a time like 08:00")
        h, m = tok.text.split(":")
        return TimeOfDay(int(h), int(m), tok.line, tok.column)


# ---- public API ----
def parse_with_diagnostics(source: str) -> tuple[Program, list[Diagnostic]]:
    """Lex + parse without ever raising on bad input.

    Args:
        source: the policy text.
    Returns:
        (program, diagnostics): the policies that parsed, plus every lexer and
        parser diagnostic sorted by (line, column). Useful for IDE-style
        reporting of many errors at once.
    """
    lexer = Lexer(source)
    tokens = lexer.tokenize()
    parser = Parser(tokens)
    program = parser.parse_program()
    diags = sorted(lexer.diagnostics + parser.diagnostics, key=lambda d: (d.line, d.column))
    return program, diags


def parse(source: str) -> Program:
    """Strict entry point: any error means the compilation fails (fail closed).

    Args:
        source: the policy text.
    Returns:
        The Program (AST) if and only if there were no errors.
    Raises:
        CompilationError: carrying all diagnostics, if anything was wrong.
    """
    program, diags = parse_with_diagnostics(source)
    if diags:
        raise CompilationError(diags)
    return program