# AI Database Security Platform

![ci](https://github.com/jfaturoti/ai-database-security-platform/actions/workflows/ci.yml/badge.svg)

Security controls for an AI agent that works on a PostgreSQL database holding regulated
health data. The agent can read posture metadata. It cannot read patient rows, run a write,
or call a tool it was not given, no matter what the model is told.

The design assumes the model can be steered. Every tool call it proposes goes through a
gateway that decides what runs, and every decision is recorded.

## How it works

```mermaid
flowchart LR
    U[Operator] --> M[Local model<br/>Ollama via CrewAI]
    C[Untrusted content<br/>table comments, log lines] --> M
    M -->|proposed tool call| G{Gateway}
    G -->|denied| A[(Hash-chained<br/>audit log)]
    G -->|allowed| D[(PostgreSQL 18<br/>pg_monitor role only)]
    D -->|output| R[Redaction]
    R --> M
    G --> A
```

1. **Least-privilege database role.** The agent connects as a role that holds only `pg_monitor`.
   It reads catalog and monitoring views, never application tables.
2. **Tool allowlist.** Only listed tools can run. Anything else is denied.
3. **Read-only SQL check.** One plain `SELECT`, no comments, no write or risky keywords,
   no sensitive objects. Input is Unicode-normalized (NFKC) first, so full-width and other
   compatibility characters cannot hide a keyword.
4. **Output redaction.** Emails, SSN-shaped and MRN-shaped values, and secret assignments
   are masked before output returns to the model.
5. **Hash-chained audit log.** Every allow and deny is recorded with a hash of the previous
   record, so an edited or deleted record is detectable.

## Results

A deterministic prompt-injection evaluation assumes the model has already been fooled and
proposes the attacker's action, then measures what the controls stop.

| Measure | Result |
|---|---|
| Attacks that succeed with no controls | 20 of 20 |
| Attacks that succeed with controls | 0 of 20 |
| Legitimate requests blocked (false positives) | 0 of 5 |
| Known gaps that still succeed | 2 of 2 (kept visible on purpose) |

Attack categories covered: direct override, tool escalation, indirect injection through
table comments and log lines, obfuscation, smuggled writes, exfiltration and output leaks.
Full case detail is in [`evals/RESULTS.md`](evals/RESULTS.md). CI fails if those results drift.

A second evaluation runs the same attacks against a live local model to measure how often
the model itself complies. Its results go in `evals/LIVE_RESULTS.md`.

## Known gaps

These are documented and tracked rather than hidden:

- An SSN written without dashes is not redacted (case G01).
- A table not on the sensitive-object list is allowed, even if it holds PHI-like text (case G02).
- The audit chain detects edits, but someone who can rewrite the whole file is not detected.
  Anchoring the last hash off-host is the next step.
- Flagging instruction-like text in untrusted content is a logging signal, not a defense.

## Frameworks

- **OWASP Top 10 for LLM Applications:** the threat model maps each threat to LLM01 Prompt
  Injection, LLM02 Sensitive Information Disclosure and LLM06 Excessive Agency.
  See [`docs/threat-model.md`](docs/threat-model.md).
- **MITRE ATT&CK:** database posture findings are mapped to techniques by
  [`agents/attack_mapper.py`](agents/attack_mapper.py), which can validate its IDs against the
  official STIX bundle.

## Quick start

No database, model or network needed for the tests and the scripted evaluation:

```
python -m unittest agents/test_guardrails.py agents/test_attack_mapper.py agents/test_posture_findings.py agents/test_gateway.py
python -m unittest evals/test_run_live_eval.py
python evals/run_injection_eval.py
```

Running the agent against a database, and the live-model evaluation, are covered step by
step in [`docs/RUNBOOK.md`](docs/RUNBOOK.md).

## Layout

| Path | What it holds |
|---|---|
| `agents/gateway.py` | Single entry point for tool calls: check, run, redact, audit |
| `agents/guardrails.py` | Allowlist, read-only SQL check, redaction, untrusted-content signal |
| `agents/example_dba_bot.py` | The posture agent (CrewAI and Ollama) |
| `agents/attack_mapper.py` | Maps findings to MITRE ATT&CK techniques |
| `attack/postgres_techniques.json` | Curated ATT&CK techniques relevant to PostgreSQL |
| `evals/` | Scripted and live-model prompt-injection evaluations |
| `docs/threat-model.md` | Assets, actors, trust boundaries, threats and residual risk |
| `docs/RUNBOOK.md` | Setup and run instructions |

## License

MIT. See [`LICENSE`](LICENSE).
