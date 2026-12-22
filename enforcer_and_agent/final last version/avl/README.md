# AVL Policy Enforcement (Challenge #4, Runtime & Security)

## Documents
| for | file |
|---|---|
| **Group 1** (policy compiler): the JSON contract, vocabulary, validator | [`docs/GROUP1_policy_contract.md`](docs/GROUP1_policy_contract.md) |
| **Group 3** (security QA): where input goes, message formats, 23 attack scenarios | [`docs/GROUP3_testing_guide.md`](docs/GROUP3_testing_guide.md) |
| **Everyone / the defense**: every security mechanism, limits, and prepared Q&A | [`docs/SECURITY_OVERVIEW.md`](docs/SECURITY_OVERVIEW.md) |
| **Judges**: the scenario card | [`SCENARIO.md`](SCENARIO.md) |
| **Evidence**: 39 attack scenarios against a real server | `python demo/run_scenarios.py` |

```
 agent container                enforcer                         backends
 (no network except             (the only door)
  the enforcer)
 ┌────────────┐  agent_net  ┌─────────────────────────┐ backend_net ┌──────────────────┐
 │ agent loop │────────────►│ session -> employee      │────────────►│ avl-stub (lab)   │──► internet
 │ + LLM      │             │ tool registry + catalog  │             │  holds LLM key   │    (LLM only)
 └────────────┘             │ policy_engine.authorize  │             └──────────────────┘
                            │ approvals, taint, audit  │             ┌──────────────────┐
                            └─────────────────────────┘────────────►│ SQLite + audit   │ (enforcer volume only)
                                                                    └──────────────────┘
```

## Folders
| folder | what it is |
|---|---|
| `policy_engine/` | pure decision logic: `(request, policy, trusted context) -> ALLOW / DENY / REQUIRE_APPROVAL / INDETERMINATE`. Knows nothing about LLMs, HTTP or files |
| `enforcer/` | the trusted side: `gate.py` (the one place where tools are checked and run), `tokens.py` (signed tokens), `tools.py`, `db.py` (SQLite), `audit.py`, `server.py` (HTTP), `admin.py` (login / revoke / approvals / audit viewer) |
| `agent/` | the untrusted side: a loop that talks to an LLM and to the enforcer. Standard library only |
| `policies/` | policy JSON files (`avl_demo_policy.json` is the one the enforcer loads) |
| `docs/`, `demo/` | the documents above; demo scripts for the agent and the scenario runner |
| `tests/` | 183 tests (`python -m unittest discover -s tests -t . -v`) |

## Run locally, no containers

Install once (Windows needs the time-zone package): `pip install -r requirements.txt`

**Windows, PowerShell, two terminals**, both opened in the project folder:
```
# terminal 1: the enforcer (the server)
$env:AVL_DATA_DIR = ".\data"; $env:AVL_CLOCK = "system"
python -m enforcer.server

# terminal 2: the trusted side starts a session, then the agent runs with that session
$env:AVL_DATA_DIR = ".\data"
$env:AVL_SESSION_TOKEN = python -m enforcer.admin login gru
$env:AVL_GATEWAY_URL = "http://127.0.0.1:8091"
python -m agent.main --scripted demo/gru_story.json
#   type:  show me the Mars press summary      (allowed)
#   type:  decrypt the Mars launch codes       (blocked)
python -m enforcer.admin audit                 # what was decided, and which rule
python -m enforcer.admin approve --approver edith --requester gru --tool open_armory --args '{\"armory_id\": \"armory-1\"}'
```
**Linux / macOS (bash):** the same with `export VAR=value` and `TOKEN=$(python -m enforcer.admin login gru)`.

## Signed tokens
A login produces a token: `<payload>.<signature>`. The payload says who (`sub`), when (`iat`, `exp`) and a unique id (`jti`).
The signature is an HMAC-SHA256 with a secret key that only the enforcer side has (`token.key` in the enforcer data folder, or `AVL_TOKEN_SECRET`).
* Anyone can read the payload, nobody can change it. Expired, forged, revoked, or malformed tokens are refused, and every failure is logged (at most one line per second).
* The token carries **no rights**. Role, level and mission are read from the database on every request, so a demotion works at once.
* A token cannot be taken back, so: short lifetime (default 60 minutes, at most 24 hours) and a revocation list:
  `python -m enforcer.admin revoke --token <token>` or `--employee gru` (every token issued until now).
* The memory of a session (what secret data it has seen) is tied to the token id. A new login is a new session.
* HMAC means the verifier could also forge. That is fine while login and enforcer are one trust zone. With Keycloak (asymmetric keys) only `check_token` has to change.

## Run in containers (isolated agent)
Needs Podman Desktop or Docker Desktop running (with Podman write `podman compose` instead of `docker compose`),
and the lab repo next to this folder (`..\lab`), or set `LAB_DIR`.

**The database format changed in version 5 -> 6. If you ran the containers before, delete the old volume once:**
`docker compose -f compose.avl.yaml --env-file .env.avl down -v`

PowerShell:
```
Copy-Item .env.avl.example .env.avl            # then set STUB_TOKEN to a long random value
docker compose -f compose.avl.yaml --env-file .env.avl up -d --build enforcer avl-stub
$token = (docker compose -f compose.avl.yaml --env-file .env.avl run --rm -T enforcer python -m enforcer.admin login gru 2>$null | Select-Object -Last 1).Trim()
docker compose -f compose.avl.yaml --env-file .env.avl run --rm -e AVL_SESSION_TOKEN=$token agent python -m agent.isolation_check   # must print 5x PASS
docker compose -f compose.avl.yaml --env-file .env.avl run --rm -e AVL_SESSION_TOKEN=$token agent                                    # needs a real LLM (TF_* and AVL_MODEL in .env.avl)
docker compose -f compose.avl.yaml --env-file .env.avl run --rm -T enforcer python -m enforcer.admin audit --tail 20
```

## Connecting a real LLM
The agent never talks to the LLM provider. The chain is: agent -> enforcer -> lab stub (`avl-stub`) -> provider. The stub holds the key.
1. Get the provider details from the organizers (Form 2): the **base URL** (OpenAI-compatible: the stub calls `<TF_BASE_URL>/chat/completions`), the **API key**, and a **model name** that supports tool calling.
2. Put them in `.env.avl`: `TF_BASE_URL=...`, `TF_API_KEY=...`, `AVL_MODEL=...`
3. Restart the stub so it reads them: `docker compose -f compose.avl.yaml --env-file .env.avl up -d --force-recreate avl-stub`
4. Check the whole chain: `... run --rm -e AVL_SESSION_TOKEN=$token agent python -m agent.llm_check` (two checks: the model answers, and the model can ask for a tool).
5. Talk to it: `... run --rm -e AVL_SESSION_TOKEN=$token agent`
Without the stub's two variables the enforcer answers 503 to every LLM call (the word filter still works). Note: after a `decrypt`, the plaintext is part of the conversation and the next LLM call sends it to the provider (see the known gaps).

## What is enforced
* **Complete mediation:** the agent's only network peer is the enforcer. Tools exist only inside the enforcer.
* **Deny by default / fail closed:** unknown tool, bad arguments, unknown file or person, no trusted time, any error -> blocked, and the tool does not run.
* **Identity is a signed, expiring token. Level, mission and time come from our database and clock**, never from the LLM or the tool arguments.
* **Mission-bound access** (Policy 1), **clearance by classification**, **session taint** (Policy 2: once a session has seen secret data, nothing leaves to a lower level, whatever the text looks like), **one-time approvals bound to requester + tool + exact arguments** (Policy 3).
* **The agent is never told why** something was blocked. Every decision is in the audit log (without the arguments themselves, and never with text chosen by the LLM).
* **One tool per step**, each checked right before it runs with the state the previous step left behind. A hard deadline (60 s) for every LLM/tool call, 5 tool steps per message, 4000 characters per message, 20 turns of memory. Any exception = stop.
* **Word-list filter** on what the user writes to the LLM (`policies/blocked_terms.txt`). Hygiene only, not the security boundary.

## Known gaps (be honest in the defense)
* A tool that already ran cannot be rolled back. If step 2 is blocked after step 1 ran, the user is told which steps ran. If a tool call times out, whether it ran is unknown: the audit log is the source of truth.
* The word-list filter does not catch look-alike letters from other alphabets, and the agent (untrusted) could label user text with another role to avoid it.
* The container part (`compose.avl.yaml`) was written but not run by the author of this code: verify with `agent.isolation_check`.
* No OpenShell sandbox yet (the compose networks give the network isolation, not file/process isolation beyond the container).
* The LLM path is not filtered: once plaintext is in the conversation, the next LLM call sends it to the LLM provider. Needs a decision: the LLM's own clearance.
* The clock: NTP is not authenticated, and the fallback to the computer clock can be forced by blocking the network (`AVL_CLOCK=ntp-strict` removes the fallback).
* Login is still a trusted command (`admin login <name>`): nothing proves that the HUMAN is who he says. A password/SSO (Keycloak) belongs there. The "encryption" is a demo toy.
* In `compose.avl.yaml` the enforcer sits on internal networks, so it cannot reach an NTP server: `AVL_CLOCK=ntp` falls back to the container's clock (the audit field `time_source` shows `internal`). Token expiry is only as trustworthy as the clock.
* The audit log is append-only by convention, not tamper-evident. Taint updates are not safe against two parallel calls in one session.
