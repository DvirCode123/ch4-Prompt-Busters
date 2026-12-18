"""Recursive-descent parser.

Grammar (EBNF):

    program    ::= policy*
    policy     ::= [ IDENT ":" ] effect IDENT "TO" IDENT IDENT [ [ "ONLY" ] "WHEN" condition ]
    effect     ::= "ALLOW" | "DENY"
    condition  ::= atom ( "AND" atom )*
    atom       ::= "TIME" "BETWEEN" TIME_LITERAL "AND" TIME_LITERAL
                 | "APPROVAL" "BY" IDENT

    (subject, action, resource are the three IDENTs, in that order)

Errors are collected, not raised one at a time: after a syntax error the
parser skips to the next ALLOW/DENY (or `LABEL:`) and keeps going.
"""
from __future__ import annotations

from .ast import (ApprovalRequired, Condition, Effect, Policy, Program,
                 TimeBetween, TimeOfDay)
from .diagnostics import CompilationError, Diagnostic
from .lexer import Lexer, Token, TokenType


class _SyntaxError(Exception):
    def __init__(self, diag: Diagnostic):
        self.diag = diag


class Parser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.pos = 0
        self.diagnostics: list[Diagnostic] = []

    # ---- token helpers ----
    @property
    def cur(self) -> Token:
        return self.tokens[self.pos]

    def _peek(self, n: int = 1) -> Token:
        return self.tokens[min(self.pos + n, len(self.tokens) - 1)]

    def _advance(self) -> Token:
        tok = self.cur
        if tok.type is not TokenType.EOF:
            self.pos += 1
        return tok

    def _expect(self, ttype: TokenType, what: str) -> Token:
        if self.cur.type is not ttype:
            found = "end of input" if self.cur.type is TokenType.EOF else repr(self.cur.text)
            raise _SyntaxError(Diagnostic(
                "E101", f"Expected {what}, found {found}", self.cur.line, self.cur.column))
        return self._advance()

    # ---- grammar ----
    def parse_program(self) -> Program:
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
        if self.cur.type in (TokenType.ALLOW, TokenType.DENY):
            return True
        return self.cur.type is TokenType.IDENT and self._peek().type is TokenType.COLON

    def _synchronize(self, start_pos: int) -> None:
        if self.pos == start_pos:
            self._advance()
        while (self.cur.type is not TokenType.EOF and not self._at_policy_start()):
            self._advance()

    def _policy(self) -> Policy:
        start = self.cur
        label = None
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
            while self.cur.type is TokenType.AND:
                self._advance()
                conditions.append(self._atom())

        return Policy(effect, subject, action, resource, tuple(conditions),
                      only, label, start.line, start.column)

    def _atom(self) -> Condition:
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
        found = "end of input" if tok.type is TokenType.EOF else repr(tok.text)
        raise _SyntaxError(Diagnostic(
            "E104", f"Expected a condition (TIME BETWEEN ... or APPROVAL BY ...), found {found}",
            tok.line, tok.column))

    def _time_literal(self) -> TimeOfDay:
        tok = self._expect(TokenType.TIME_LITERAL, "a time like 08:00")
        h, m = tok.text.split(":")
        return TimeOfDay(int(h), int(m), tok.line, tok.column)


# ---- public API ----
def parse_with_diagnostics(source: str) -> tuple[Program, list[Diagnostic]]:
    """Never raises on bad input; returns whatever parsed plus all diagnostics."""
    lexer = Lexer(source)
    tokens = lexer.tokenize()
    parser = Parser(tokens)
    program = parser.parse_program()
    diags = sorted(lexer.diagnostics + parser.diagnostics, key=lambda d: (d.line, d.column))
    return program, diags


def parse(source: str) -> Program:
    """Strict entry point: any error means the compilation fails (fail closed)."""
    program, diags = parse_with_diagnostics(source)
    if diags:
        raise CompilationError(diags)
    return program