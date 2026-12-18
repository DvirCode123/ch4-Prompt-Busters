"""Lexer: policy text -> tokens.

Keywords are case-insensitive; identifiers keep their case.
`#` starts a comment that runs to the end of the line.
Time literals are lexed as written (HH:MM); range checking (e.g. 29:00)
is left to semantic analysis.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum, auto

from .diagnostics import Diagnostic

class TokenType(Enum):
    ALLOW = auto()
    DENY = auto()
    TO = auto()
    WHEN = auto()
    ONLY = auto()
    TIME = auto()
    BETWEEN = auto()
    AND = auto()
    APPROVAL = auto()
    BY = auto()
    IDENT = auto()
    TIME_LITERAL = auto()
    COLON = auto()
    EOF = auto()


KEYWORDS = {t.name: t for t in (
    TokenType.ALLOW, TokenType.DENY, TokenType.TO, TokenType.WHEN,
    TokenType.ONLY, TokenType.TIME, TokenType.BETWEEN, TokenType.AND,
    TokenType.APPROVAL, TokenType.BY,
)}


@dataclass(frozen=True)
class Token:
    type: TokenType
    text: str
    line: int
    column: int

    def __str__(self) -> str:
        return f"{self.type.name}({self.text!r})" if self.text else self.type.name


_TOKEN_RE = re.compile(r"""
    (?P<COMMENT>\#[^\n]*)
  | (?P<NEWLINE>\n)
  | (?P<WS>[ \t\r]+)
  | (?P<TIME_LITERAL>\d{1,2}:\d{2})(?![\w:])
  | (?P<IDENT>[A-Za-z_][A-Za-z0-9_\-]*)
  | (?P<COLON>:)
""", re.VERBOSE)


class Lexer:
    def __init__(self, source: str):
        self.source = source
        self.diagnostics: list[Diagnostic] = []

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        pos, line, line_start = 0, 1, 0
        src = self.source
        while pos < len(src):
            m = _TOKEN_RE.match(src, pos)
            col = pos - line_start + 1
            if m is None:
                self.diagnostics.append(Diagnostic(
                    "E001", f"Unexpected character {src[pos]!r}", line, col))
                pos += 1          # skip it and keep lexing, to report more errors
                continue
            kind, text = m.lastgroup, m.group()
            if kind == "NEWLINE":
                line += 1
                line_start = m.end()
            elif kind == "IDENT":
                ttype = KEYWORDS.get(text.upper(), TokenType.IDENT)
                tokens.append(Token(ttype, text, line, col))
            elif kind in ("TIME_LITERAL", "COLON"):
                tokens.append(Token(TokenType[kind], text, line, col))
            # COMMENT / WS: skipped
            pos = m.end()
        tokens.append(Token(TokenType.EOF, "", line, pos - line_start + 1))
        return tokens