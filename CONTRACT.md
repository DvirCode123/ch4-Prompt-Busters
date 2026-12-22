# Compiler output and how it reaches the enforcer

    python -m compiler policies/avl.policy

writes four files into `compiled/`, and only if the whole compilation succeeds:

| file | for |
|---|---|
| `policy.json` | the enforcer. Start it with `AVL_POLICY=compiled/policy.json` |
| `trace.json` | audit: source policy -> line, text, generated rule ids |
| `tests.json` | generated allow / deny / require_approval cases |
| `permissions.txt` | a person: what the policy grants once all rules are combined |

## policy.json

The format is the enforcer's, schema 1.1. Its own description is the authority:
`enforcer_and_agent/final last version/avl/docs/GROUP1_policy_contract.md`.
The enforcer's loader rejects unknown fields and condition types, so the
compiler writes nothing outside that contract.
`tests/test_enforcer_contract.py` loads the compiled project policy with the
enforcer's real loader.

How the policy language maps to it:

| in the policy | in policy.json |
|---|---|
| `ALLOW` / `DENY` | `"effect": "allow"` / `"deny"` |
| `TIME BETWEEN a AND b` | condition `time_range` (start included, end excluded) |
| a bare name, e.g. `task_active` | the condition object declared for that name in `config/organization.json` |
| `APPROVAL BY role` | the rule's effect becomes `require_approval`, with `"approval": {"approver_role", "ttl_seconds"}` |
| `ONLY WHEN ... TIME BETWEEN a AND b` | one more rule: `deny` with `outside_time_range` |
| label `AVL-203` | rule ids `AVL-203-A`, `AVL-203-B`, and `source_policy` / `source_text` on each rule |

`timezone`, `approval_ttl_seconds`, `levels` and `classifications` come from
`config/organization.json`.

### Approval cannot be bypassed by another ALLOW

The enforcer ranks effects: deny, then require_approval, then allow. While an
approval rule applies, no ALLOW can win over it. But the approval rule applies
only while its other conditions hold (its time window, its named conditions);
outside them a second ALLOW on the same action would grant it with no approval.
The compiler closes that gap statically: a policy with `APPROVAL BY` must be the
only ALLOW for its role, action and resource, otherwise compilation fails (E213).

The enforcer itself guarantees that the approver is a different person, in the
right role, and that the approval is single-use and bound to the exact call.

### ONLY WHEN and named conditions

`ONLY WHEN` means the action is forbidden whenever the conditions do not hold,
even if another policy allows it. For a time window that is a deny rule. The
enforcer has no negated form of the named conditions, so for those the same
static rule applies: a second ALLOW for the same role, action and resource is a
compile error (E213). With deny as the default, nothing else can grant the action.

## tests.json

```json
{
  "id": "T041",
  "request": {"role": "minion", "action": "open", "resource": "armory"},
  "context": {"time": "08:00", "conditions": ["task_active"]},
  "expected": "require_approval",
  "because": ["AVL-302-A"]
}
```

`context.conditions` lists the named conditions that hold; all others do not.
`because` lists the rules that decide the outcome; an empty list means denied
by default. The expected decisions are computed from the compiled rules, so
they show that a runtime enforces what was compiled. They do not show that the
English was translated correctly; `permissions.txt` is for that.

## Limits

- The four files are each replaced atomically, but not as one unit.
  `policy.json` is replaced last, so an interrupted run leaves the old policy.
- One `TIME BETWEEN` and one `APPROVAL BY` per policy. Time windows cannot cross
  midnight (the enforcer could, the analysis cannot).
- Rules match exact names. There are no wildcards. Levels are used only through
  the `clearance_covers` conditions, not as a rule's own `level`.
- The trace finds source text by line number. Two policies that start on the
  same line both show that whole line.

## Diagnostics

| range | stage |
|---|---|
| E0xx, E1xx | lexer, parser |
| E2xx | semantic checks against `config/organization.json` |
| W3xx | analysis, per generated rule |

W301 never takes effect (exact: also when several deny rules cover it only
together). W302 partly overridden by a deny. W303 redundant. W302 and W303
compare two rules at a time.

`config/organization.json` is validated before anything is compiled: a known
IANA timezone; role, resource, action and condition names that are lower-case
identifiers of the policy language and not one of its keywords; a positive
`approval_ttl_seconds` for existing roles.
