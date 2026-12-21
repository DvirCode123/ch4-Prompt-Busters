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

### Trusted context and failing closed

The request tells the runtime who is asking and for what. Everything a
condition is evaluated against must come from the runtime's own sources, never
from the agent's message:

- the requester's role: from the authenticated session;
- the time: from the runtime's clock, converted to the rule's `timezone`;
- approvals: from the runtime's own approval records, bound to this requester,
  action and resource, and still valid.

If any of these cannot be obtained (no authenticated identity, clock or
timezone data unavailable, approval store unreachable), the request is denied.
The same applies if `policy.json` is missing or cannot be parsed. A condition
that cannot be evaluated never counts as holding, and never counts as not
holding in a way that would let an allow rule win.

## trace.json

One entry per source policy: its label, line, source text, the kind of
transformation (`allow`, `deny`, `allow_only`) and the ids of the rules it
produced. Use it to go from a rule id in the audit log back to the policy text.

The source text is found by line number. If two policies start on the same
line, both entries show that whole line.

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

## Limits

- The four files are each replaced atomically, but not as one unit.
  `policy.json` is replaced last, so an interrupted run leaves the old policy
  in place; the other three files may then be newer than the policy.
- `ONLY WHEN` takes at most 25 conditions (deny rule ids run from `-B` to `-Z`).
  More is a compile error (E212), never a silently dropped condition.
- Time windows cannot cross midnight and there are no days of the week.
- Rules match exact names. There are no wildcards and no role hierarchy.

## Compiler diagnostics

| range | stage |
|---|---|
| E0xx, E1xx | lexer, parser |
| E2xx | semantic checks against `config/organization.json` |
| W3xx | analysis, per generated rule: W301 never takes effect, W302 partly overridden, W303 redundant |

W301 is exact: it also reports an allow rule that several deny rules cover only
together. W302 and W303 compare two rules at a time.

`config/organization.json` is validated before anything is compiled: a known
IANA timezone, and role, resource and action names that are lower-case
identifiers of the policy language and not one of its keywords.
