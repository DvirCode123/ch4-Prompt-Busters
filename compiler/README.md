# Policy Compiler - Frontend (Lexer, Parser, AST)

This part of the compiler turns a **policy text file** written by the AVL
security administrator into a **syntax tree (AST)** that later stages
(semantic analysis, policy analysis, code generation) can work with.

It checks **syntax only**. It does not know whether `minion` is a real role or
whether `avl_database` supports `read`; that is the semantic analyzer's job.

```
avl.policy (text) --Lexer--> tokens --Parser--> AST (Program)
                       \________ diagnostics (errors) ________/
```

## Input

Plain text, e.g. `avl.policy`:

```
# Comments start with '#'
AVL-001: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00
DENY minion TO retrieve armory_credentials
ALLOW minion TO modify avl_database WHEN APPROVAL BY security_officer AND TIME BETWEEN 08:00 AND 12:00
```

### Grammar

```
program   ::= policy*
policy    ::= [ LABEL ":" ] ("ALLOW"|"DENY") subject "TO" action resource
              [ ["ONLY"] "WHEN" condition ]
condition ::= atom ( "AND" atom )*
atom      ::= "TIME" "BETWEEN" HH:MM "AND" HH:MM
            | "APPROVAL" "BY" role
            | NAME                     (a runtime condition, e.g. task_active)
```

Rules:
- Keywords are case-insensitive; names (roles, actions, resources, labels) keep their case.
- A policy may span several lines; there is no terminator (no `;`). A new policy starts at `ALLOW`, `DENY` or `LABEL:`.
- Names are letters, digits, `_`, `-`, starting with a letter or `_`. Keywords (`ALLOW`, `TO`, `TIME`, ...) cannot be used as names.
- Multiple conditions after `WHEN` are ANDed.
- `ONLY WHEN` marks an exclusive restriction; semantic analysis later expands it into an ALLOW rule plus a DENY-outside rule.

## Output

`parse(source)` returns a `Program` containing a tuple of `Policy` objects:

```python
Policy(effect=Effect.ALLOW, subject="minion", action="read",
       resource="avl_database",
       conditions=(TimeBetween(TimeOfDay(8, 0), TimeOfDay(18, 0)),),
       only=True, policy_id="AVL-001", line=2, column=1)
```

All nodes are immutable and carry `line`/`column` for error messages and the
compilation trace. Times are **not** range-checked here (`29:00` parses).

## Errors (fail closed)

- `parse(source)` raises `CompilationError` if there is **any** error. No partial result is returned, so a broken policy can never be compiled by accident.
- `parse_with_diagnostics(source)` never raises; it returns `(program, diagnostics)` with all errors, for reporting many problems at once.
- After a syntax error the parser skips to the next policy and keeps going, so one run reports many errors.

| Code | Meaning |
|---|---|
| E001 | Unexpected character (lexer) |
| E101 | Expected a specific token (message says which) |
| E102 | A policy must start with ALLOW or DENY |
| E103 | `ONLY` must be followed by `WHEN` |
| E104 | Expected a condition after `WHEN` / `AND` |

Example:

```
[ERROR] E101 at line 2, col 14: Expected 'TO', found 'read'
```

## Usage

```python
from compiler.parser import parse
from compiler.diagnostics import CompilationError

try:
    program = parse(open("policies/avl.policy").read())
except CompilationError as e:
    for d in e.diagnostics:
        print(d)
```

## Files

| File | Role |
|---|---|
| `compiler/lexer.py` | text -> `Token` list (keywords, identifiers, times, comments) |
| `compiler/parser.py` | tokens -> `Program` (recursive descent, error recovery) |
| `compiler/ast.py` | AST node definitions |
| `compiler/diagnostics.py` | `Diagnostic`, `Severity`, `CompilationError` |
| `tests/test_lexer.py`, `tests/test_parser.py` | unit tests |

## Running tests

From the project root (the folder containing `compiler/` and `tests/`):

```bash
python -m pytest
```

with a `pytest.ini` containing:

```ini
[pytest]
pythonpath = .
testpaths = tests
```