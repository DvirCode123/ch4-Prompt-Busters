# Compiled policy format (compiler -> runtime)

`python -m compiler policies/avl.policy` writes four files into `compiled/`:
`policy.json`, `trace.json`, `tests.json` and `permissions.txt`. They are
written only if the whole compilation succeeds.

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
| `approval` | `approver_role`, `allow_self_approval` | a valid approval by that role exists for this request |
| `no_approval` | same | exactly when `approval` does not hold |
| `all` | `conditions` (list) | every listed condition holds |

Notes for the runtime:

- `end` is exclusive: 18:00 itself is outside 08:00-18:00.
- Windows never cross midnight; the compiler rejects those.
- `allow_self_approval` is always `false`: an approval given by the requester
  does not count, whatever role the requester has.
- An unknown condition type must be treated as an error and the request denied.

## trace.json

One entry per source policy: its label, line, source text, the kind of
transformation (`allow`, `deny`, `allow_only`) and the ids of the rules it
produced. Use it to go from a rule id in the audit log back to the policy text.

## tests.json

Allow/deny cases generated from the compiled rules, on both sides of every
time-window edge and for every combination of approvals:

```json
{
  "id": "T005",
  "request": {"role": "minion", "action": "withdraw", "resource": "shrink_ray"},
  "context": {"time": "08:00", "approved_by": []},
  "expected": "deny",
  "because": ["AVL-002-B"]
}
```

`context` is what the runtime normally takes from trusted sources: local time
in the policy timezone, and the roles that approved this request (the requester
excluded). `because` lists the rules that decide the outcome; an empty list
means denied by default. The runtime should pass every case.

## permissions.txt

One line per role, action and resource in the organization: when it is
allowed once all rules are combined. Read it before deploying a policy,
especially one that was translated from English by an LLM.

## Compiler diagnostics

| range | stage |
|---|---|
| E0xx, E1xx | lexer, parser |
| E2xx | semantic checks against `config/organization.json` |
| W3xx | analysis: W301 policy never takes effect, W302 partly overridden, W303 redundant |
