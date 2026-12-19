# ai-database-security-platform

An experiment in using locally deployed LLMs to help with PostgreSQL security work: posture checks, compliance-style review, and drafting remediation guidance. A human reviews every finding.

## Status

| Area | Status |
|---|---|
| DBA posture agent (`agents/example_dba_bot.py`) | Written, not yet run against a live database in this repo |
| Threat detection on logs | Planned |
| Compliance validation | Planned |
| Incident response | Planned |
| Offensive security testing | Planned, with the guardrails below |

## DBA posture agent

The agent connects as a least-privilege monitoring role (`pg_monitor`), takes a small snapshot of connections, privileged roles, and schemas, and asks a local model (Ollama) to summarize it. It reads catalog and monitoring views, not table data.

Setup and settings are in [`agents/README.md`](agents/README.md).

## Guardrails

- **Authorization first.** Any testing feature will run only against databases the owner has authorized in writing, and it will check a scope file before every test.
- **Read-only by default.** Current agents do not change database state.
- **Credentials stay out of code.** Passwords come from environment variables. `.env` is ignored by git.
- **Model output is a draft.** Findings go to a person for review. They don't drive access decisions by themselves.

## Not claimed

This project does not replace SOC analysts or DBA monitoring. It may help with triage and drafting, but it has not been evaluated against real incident data, and no performance or detection-rate figures are published here.
