# Compiled policy format (compiler -> runtime)

`python -m compiler policies/avl.policy` writes `compiled/policy.json` and
`compiled/trace.json`. Both are written only if the whole compilation succeeds.

## policy.json

```json
{
  "schema_version": "1.0",
  "default_effect": "deny",
  "combining_algorithm": "deny_overrides",
  "rules": [ ... ]
}
```

Decision for a request: collect the rules whose `subject_role`, `action` and
`resource` equal the request's and whose condition holds. If any of them is
`deny`, deny. Otherwise allow if there is at least one. Otherwise deny.

A rule:

| field | meaning |
|---|---|
| `id` | `<policy label>-<letter>`, e.g. `AVL-001-B` |
| `effect` | `allow` or `deny` |
| `subject_role`, `action`, `resource` | exact, lower-case names from `config/organization.json` |
| `condition` | optional. No key at all means the rule always applies |

Condition types:

| type | fields | holds when |
|---|---|---|
| `time_range` | `start`, `end`, `timezone` | `start <= now < end` (local time, `HH:MM`) |
| `outside_time_range` | same | exactly when `time_range` does not hold |
| `approval` | `approver_role` | a valid approval by that role exists for this request |
| `no_approval` | `approver_role` | exactly when `approval` does not hold |
| `all` | `conditions` (list) | every listed condition holds |

Notes for the runtime:

- `end` is exclusive: 18:00 itself is outside 08:00-18:00.
- Windows never cross midnight; the compiler rejects those.
- An approval must come from someone other than the requester. The compiler
  cannot express that, the runtime has to enforce it for every `approval`.
- An unknown condition type must be treated as an error and the request denied.

## trace.json

One entry per source policy: its label, line, source text, the kind of
transformation (`allow`, `deny`, `allow_only`) and the ids of the rules it
produced. Use it to go from a rule id in the audit log back to the policy text.

## Compiler diagnostics

| range | stage |
|---|---|
| E0xx, E1xx | lexer, parser |
| E2xx | semantic checks against `config/organization.json` |
| W3xx | analysis: W301 policy never takes effect, W302 partly overridden, W303 redundant |
