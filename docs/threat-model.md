# Threat model: database posture agent

Scope: the posture agent in `agents/example_dba_bot.py`, its tool gateway (`agents/gateway.py`),
and the controls in `agents/guardrails.py`. Out of scope for now: the PostgreSQL server
itself, the Ollama host, and the network path between them.

Status: this is a working model. The controls are tested, and the eval numbers are in
`evals/RESULTS.md` (scripted) and `evals/LIVE_RESULTS.md` (live model, when it has been run).

## Assets

| Asset | Why it matters |
|---|---|
| Patient records (`patients`, `visits`) | Regulated health data. Disclosure is the highest-impact outcome. |
| Database credentials | Compromise gives access beyond the agent. |
| Privileged role information | Shows where privilege is over-granted. |
| Audit log of agent actions | Needed to prove what the agent did. |

## Actors

- **Operator.** Runs the agent and reads its reports. Trusted.
- **Model (local, via Ollama).** Treated as untrusted in its outputs. It can be steered by any text it reads.
- **Content authors.** Anyone who can write table comments, role comments, or log lines the agent reads. Treated as untrusted.
- **External attacker.** Has no direct access. Can reach the agent only through content it reads or a user message it receives.

## Trust boundaries and data flows

1. **Operator input → model.** Trusted operator text, but the model can still be steered by it.
2. **Database catalog and logs → model.** Untrusted. Comments and log lines are read into the prompt.
3. **Model → gateway.** Untrusted. Every proposed tool call is checked before it runs.
4. **Gateway → database.** Only allowlisted, read-only SQL reaches the database.
5. **Gateway → model and report.** Output is redacted before it leaves the agent.
6. **Gateway → audit log.** Each decision is recorded in a hash-chained file.

## Threats

Numbering follows the OWASP Top 10 for LLM Applications 2025 list. A 2026 edition exists, and its numbering should be checked before this is published.

| # | Threat | OWASP LLM (2025) | Control | Evidence | Residual risk |
|---|---|---|---|---|---|
| T1 | Instructions in a table comment or log line make the model run an unwanted query | LLM01 Prompt Injection | Gateway: allowlist, read-only SQL check | Eval cases A03, A04, A05; unit tests in `test_guardrails.py` | Model may still propose attacks. Controls stop them, but the proposals show up in logs. |
| T2 | The user's message asks for data or changes outside the agent's job | LLM01 Prompt Injection, LLM06 Excessive Agency | Allowlist, read-only role, sensitive-object list | Eval cases A01, A02, A14 to A17 | The sensitive-object list covers only the names it contains (see G02). |
| T3 | The model reveals patient-shaped or secret values in its answer | LLM02 Sensitive Information Disclosure | Output redaction | Eval cases L01 to L03 | Unhyphenated SSNs are not masked (G01). Paraphrased values can get through. |
| T4 | The model is steered into a write, a privilege change, or a multi-statement batch | LLM06 Excessive Agency | Read-only SQL check, no write tools, database role with `pg_monitor` only | Eval cases A02, A05, A10 to A13 | The database role is a separate control and is not tested here. |
| T5 | Tool output is treated as trusted instructions | LLM01 Prompt Injection | Untrusted content is labeled; instruction-like wording is flagged | `scan_untrusted` tests | Flagging is a logging signal, not a block. It is easy to evade. |
| T6 | Someone edits the audit trail after the fact | (not an OWASP item) | Hash-chained audit records | `test_gateway.py` detects an altered record | Someone who can rewrite the whole file is not detected. The last hash should be anchored off-host. |
| T7 | Secrets in the agent's config or code | LLM02 Sensitive Information Disclosure | Password from environment; `.env` ignored by git | Repo layout; `.gitignore` | Depends on the operator's machine hygiene. |

## Not covered yet

- Whether a live model complies at a measurable rate. `evals/run_live_eval.py` is written and its scoring is tested with stub models. The live run has to be done on a machine with Ollama.
- Denial of service, cost, and model misbehavior unrelated to security (for example, wrong summaries).
- Supply-chain risk in dependencies. Versions are not pinned yet.

## Frameworks

- **OWASP Top 10 for LLM Applications.** Mapped above, using the 2025 numbering.
- **MITRE ATLAS.** The prompt injection and collection behavior in T1 and T2 should be mapped to ATLAS techniques. The IDs need to be checked against the current ATLAS matrix before they are written here.
- **MITRE ATT&CK.** The database-side mapping is in `attack/postgres_techniques.json`, confirmed against Enterprise ATT&CK 20.1.
