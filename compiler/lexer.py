"""Lexer: policy text -> list of tokens.

Rules:
  * Keywords are case-insensitive (`allow` == `ALLOW`); identifiers keep case.
  * `#` starts a comment that runs to the end of the line.
  * Whitespace and newlines only separate tokens (policies may span lines).
  * Time literals (`H:MM` / `HH:MM`) are lexed as written; range checking
    (e.g. 29:00) is left to semantic analysis.
  * Identifiers: letters, digits, `_` and `-`, starting with a letter or `_`.
    So `AVL-001` is one identifier.
  * Anything else is reported as E001 and skipped, so we can report several
    errors in one run.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum, auto

from .diagnostics import Diagnostic


class TokenType(Enum):
    """Every kind of token the lexer can produce."""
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
    IDENT = auto()          # role / action / resource / label name
    TIME_LITERAL = auto()   # e.g. 08:00
    COLON = auto()          # after a policy label: `AVL-001:`
    EOF = auto()            # always the last token


# Reserved words: upper-case text -> token type. These can never be used as
# role/action/resource names.
KEYWORDS = {t.name: t for t in (
    TokenType.ALLOW, TokenType.DENY, TokenType.TO, TokenType.WHEN,
    TokenType.ONLY, TokenType.TIME, TokenType.BETWEEN, TokenType.AND,
    TokenType.APPROVAL, TokenType.BY,
)}


@dataclass(frozen=True)
class Token:
    """One lexical unit.

    Attributes:
        type: the TokenType.
        text: exact source text ("" for EOF).
        line, column: 1-based position of the first character.
    """
    type: TokenType
    text: str
    line: int
    column: int

    def __str__(self) -> str:
        """Short debug form, e.g. IDENT('minion')."""
        return f"{self.type.name}({self.text!r})" if self.text else self.type.name


# One master regex; `m.lastgroup` tells us which alternative matched.
# The (?![\w:]) after TIME_LITERAL stops `08:00:30` or `08:00x` from being
# accepted as a time.
_TOKEN_RE = re.compile(r"""
    (?P<COMMENT>\#[^\n]*)
  | (?P<NEWLINE>\n)
  | (?P<WS>[ \t\r]+)
  | (?P<TIME_LITERAL>\d{1,2}:\d{2})(?![\w:])
  | (?P<IDENT>[A-Za-z_][A-Za-z0-9_\-]*)
  | (?P<COLON>:)
""", re.VERBOSE)


class Lexer:
    """Turns policy source text into tokens.

    Usage:
        lexer = Lexer(source)
        tokens = lexer.tokenize()      # always ends with an EOF token
        lexer.diagnostics              # lexical errors (E001), possibly empty
    """

    def __init__(self, source: str):
        """Store the source text; no work is done until tokenize()."""
        self.source = source
        self.diagnostics: list[Diagnostic] = []

    def tokenize(self) -> list[Token]:
        """Scan the whole source.

        Returns:
            All tokens in order, ending with an EOF token. Whitespace and
            comments are dropped. Unexpected characters add an E001
            diagnostic to `self.diagnostics` and are skipped (no token).
        """
        tokens: list[Token] = []
        pos, line, line_start = 0, 1, 0   # line_start = index where this line begins
        src = self.source
        while pos < len(src):
            m = _TOKEN_RE.match(src, pos)
            col = pos - line_start + 1
            if m is None:
                # Nothing matches: report, skip one char, keep going.
                self.diagnostics.append(Diagnostic(
                    "E001", f"Unexpected character {src[pos]!r}", line, col))
                pos += 1
                continue
            kind, text = m.lastgroup, m.group()
            if kind == "NEWLINE":
                line += 1
                line_start = m.end()
            elif kind == "IDENT":
                # Keyword or plain identifier? Keywords are case-insensitive.
                ttype = KEYWORDS.get(text.upper(), TokenType.IDENT)
                tokens.append(Token(ttype, text, line, col))
            elif kind in ("TIME_LITERAL", "COLON"):
                tokens.append(Token(TokenType[kind], text, line, col))
            # COMMENT / WS: produce no token
            pos = m.end()
        tokens.append(Token(TokenType.EOF, "", line, pos - line_start + 1))
        return tokens