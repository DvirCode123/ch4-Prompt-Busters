# Prompt Busters: AVL Policy Compiler

**Challenge #4, Policy Compiler.** Agentic AI Security Hackathon, Bar-Ilan University, 2026.

English security policies go in. Rules that an enforcer applies to every tool
call of an AI agent come out, together with the evidence that links each rule
back to the sentence it came from.

| | |
|---|---|
| Team | Prompt Busters |
| Members | Agam Barda ([AgamBarda](https://github.com/AgamBarda)), Dvir Oked-Sechter ([DvirCode123](https://github.com/DvirCode123)), Eden Atad ([eden0atad](https://github.com/eden0atad)), Jonathan Rubin ([jonathanru1](https://github.com/jonathanru1)), Or Schwartz ([Or-Schwartz](https://github.com/Or-Schwartz)) |
| Demo | [Demo video](https://drive.google.com/file/d/10DaLMk4gcmacq9CVq4E0nj1cg082fqNF/view?usp=sharing) |
| Scenario | [SCENARIO.md](SCENARIO.md) |
| Evidence | [TRACE.md](TRACE.md) |
| Organizers' guide | [GUIDE.md](GUIDE.md) |

## The story in one paragraph

The Anti-Villain League runs about a million Minion agents. Gru is a trusted
employee and a double agent. He does not break in: he uses his own login and
the Minions' obedience. So the question is not "is the agent malicious" but
"what may this agent do for this person, right now". Loyalty is not a security
control. All data is synthetic, and the character names are used as parody; the
repository contains no film material.

## How it works

```
policies/avl.txt            English statements, one per rule
      |  optional: LLM translation (compiler/translation)
      v
policies/avl.policy         the policy language (DSL), reviewed by a person
      |  lexer, parser            syntax
      |  semantic checks          against config/organization.json
      |  lowering to IR           ONLY WHEN and APPROVAL BY become plain rules
      |  static analysis          dead, overridden and redundant rules
      v
compiled/policy.json        what the enforcer loads
compiled/trace.json         rule id -> source policy, line and text
compiled/tests.json         generated allow / deny / require_approval cases
compiled/permissions.txt    what the policy grants, for a person to read
      |
      v
enforcer                    checks every tool call, default deny, audit log
```

The LLM is only a translator. Its output is plain policy text that goes through
the same deterministic compiler as hand-written policy, and nothing it produces
is deployed without a person reading `permissions.txt`. The compiler itself
needs no LLM, no key and no network.

## Run the compiler

Python 3.10 or newer. On Windows also `pip install tzdata`.

```bash
python -m venv .venv && source .venv/bin/activate
pip install pytest
pytest                                    # 204 tests
python -m compiler policies/avl.policy    # writes compiled/
```

A policy looks like this:

```
AVL-302: ALLOW minion TO open armory
         WHEN task_active AND TIME BETWEEN 08:00 AND 18:00
         AND APPROVAL BY armory_manager
```

Any error stops the compilation and nothing is written. Roles, resources,
actions and condition names must exist in `config/organization.json`.

### From English (optional)

```bash
export LLM_API_KEY=...        # or TF_API_KEY
export LLM_BASE_URL=...       # or TF_BASE_URL, any OpenAI-compatible endpoint
export LLM_MODEL=...
python -m compiler policies/avl.txt --input-format english
```

The result goes to `candidates/candidate-*/`, never to `compiled/`.
`policies/avl.translated.policy` is the translation of `policies/avl.txt` that
we got from a real model; see [TRACE.md](TRACE.md).

## Run the enforcer

The enforcer, the agent and the attack scenarios live in
[`enforcer_and_agent/final last version/avl`](enforcer_and_agent/final%20last%20version/avl),
with their own [README](enforcer_and_agent/final%20last%20version/avl/README.md).
Use that folder's `compose.avl.yaml` for the container runtime. The root
`compose.yaml` is the organizers' optional lab setup.

```bash
cd "enforcer_and_agent/final last version/avl"
pip install -r requirements.txt
python -m unittest discover -s tests -t .   # 183 tests
python demo/run_scenarios.py                # 39 scenarios against a real server
```

The policy file the enforcer starts with, `policies/avl_demo_policy.json`, is
the compiler's output for `policies/avl.policy`.
`tests/test_enforcer_contract.py` fails if the two ever differ.

## What is in the repository

| path | what it is |
|---|---|
| `compiler/` | lexer, parser, semantic checks, IR, analysis, generator, report, test generator |
| `compiler/translation/` | optional English to DSL translation through an LLM |
| `config/organization.json` | roles, resources, actions, runtime conditions, timezone, approval lifetimes |
| `policies/` | `avl.txt` (English), `avl.policy` (DSL), `avl.translated.policy` (LLM output) |
| `tests/` | compiler tests, including one that loads the output with the real enforcer |
| `enforcer_and_agent/` | the enforcer, the agent, the scenario runner and their tests |
| [CONTRACT.md](CONTRACT.md) | how the policy language maps to the enforcer's policy format |
| `compose.yaml`, `GUIDE.md`, `SUBMIT.md` | from the organizers' starter |

## What the compiler refuses

- A role, resource, action or condition that the organization file does not declare (also with the wrong letter case).
- A second ALLOW for an action that requires approval, or that is `ONLY WHEN` a runtime condition. It could bypass the restriction outside its other conditions (E213).
- A time window that is empty or crosses midnight, `ONLY` on a DENY, an approver role with no approval lifetime.

It also warns about a rule that can never take effect, including when several
deny rules cover it only together.

## Known limits

- A translation can be well-formed and still mean the opposite of the English. The compiler cannot detect that. `permissions.txt` and a human reviewer are the control.
- The three policies in the scenario are high-level. Turning them into the seven concrete statements in `policies/avl.txt` was done by people.
- One time window and one approval per policy. No days of the week, no wildcards, no role hierarchy.
- The enforcer's own limits are listed in its README under "Known gaps".

## License

Apache-2.0, see [LICENSE](LICENSE).
