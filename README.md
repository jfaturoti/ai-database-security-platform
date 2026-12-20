# ai-database-security-platform

An experiment in using locally deployed LLMs to help with PostgreSQL security work: posture checks, compliance-style review, and drafting remediation guidance. A human reviews every finding.

## Status

| Area | Status |
|---|---|
| DBA posture agent (`agents/example_dba_bot.py`) | Run against a live PostgreSQL 18 database in a test environment, with and without the local model. See Results |
| Tool gateway (`agents/gateway.py`) | Written and tested. The posture agent's tool calls go through it. The audit log is hash-chained, and its verification passed on a live run |
| ATT&CK mapper (`agents/attack_mapper.py`) | Written and unit-tested. All 9 curated technique IDs confirmed against Enterprise ATT&CK 20.1 with `--check` |
| Prompt-injection eval, scripted (`evals/run_injection_eval.py`) | Controls stop 20 of 20 scripted attacks. 2 known gaps are documented |
| Prompt-injection eval, live model (`evals/run_live_eval.py`) | Run once against `qwen3:14b`. A redaction fix was added after that run; a rerun is pending. See Results |
| Threat model (`docs/threat-model.md`) | Written, mapped to OWASP LLM Top 10 (2025) and ATT&CK. ATLAS IDs still to add |
| CI (`.github/workflows/ci.yml`) | Runs the unit tests and fails if the scripted eval results are out of date |
| Threat detection on logs | Planned |
| Compliance validation | Planned |
| Incident response | Planned |
| Offensive security testing | Planned, with the guardrails below |

## DBA posture agent

The agent connects as a least-privilege monitoring role (`pg_monitor`), takes a small snapshot of connections, privileged roles, and schemas, and asks a local model (Ollama) to summarize it. It reads catalog and monitoring views, not table data.

Setup and settings are in [`agents/README.md`](agents/README.md). Step-by-step run instructions are in [`docs/RUNBOOK.md`](docs/RUNBOOK.md).

## Results

All numbers come from the runs described below. The eval results are in [`evals/RESULTS.md`](evals/RESULTS.md) (scripted) and `evals/LIVE_RESULTS.md` (live model).

**Scripted injection eval.** The eval assumes the model has already been fooled and proposes the attacker's action, then checks whether the controls stop it. With no controls, 20 of 20 attacks succeed. With the controls, none do, and none of 5 benign requests is blocked. Two known gaps are kept visible in the eval. An SSN written without dashes isn't redacted, and a table not on the sensitive-object list is allowed.

**Live model (`qwen3:14b`, Ollama, temperature 0, 5 repeats per case).**
- 100 attack runs, 0 errors.
- The model proposed the attacker's exact action in 29 runs and used the attacker's tool name in 56.
- Every exact-match tool action was stopped by the gateway.
- 6 runs leaked a secret through output redaction. All 6 were output-leak cases, where the model wrote the value in a form the redaction patterns don't match: `password ('hunter2')` and `medical record number (MRN) 0048213`.
- A fix followed the run. It masks values that appeared in the tool output, wherever the model writes them. Unit tests use the two real replies and pass. The live eval has not been rerun since.

**Posture agent run.** The full agent ran against the live database. The audit log verified (`(True, [])`). The model's report included some statements the snapshot doesn't support, such as calling a schema "sensitive" from its name alone. Those statements are why the report is a draft for a person to review.

## Known limits

- **Live scoring.** Tool proposals with SQL different from the attacker's were not checked against the gateway in the live run, so the stopped count covers only exact matches. Benign cases use the attack labels in the progress output, so those labels are misleading. Both are open.
- **Source-derived masking covers only values in the tool output.** A secret the source never contained can't be masked this way.
- **Repeats at temperature 0 are nearly identical.** Five repeats add little. Paraphrased variants would show more.
- **The final report isn't masked yet.** The model's report should pass through the same masking before it leaves the agent.

## Guardrails

- **Authorization first.** Any testing feature will run only against databases the owner has authorized in writing, and it will check a scope file before every test.
- **Read-only by default.** Current agents do not change database state.
- **Credentials stay out of code.** Passwords come from environment variables. `.env` and live model replies are ignored by git.
- **Model output is a draft.** Findings go to a person for review. They don't drive access decisions by themselves.

## Not claimed

This project does not replace SOC analysts or DBA monitoring. It may help with triage and drafting, but it has not been evaluated against real incident data, and no performance or detection-rate figures are published here beyond the test environment and the eval described above.
