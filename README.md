# Prompt-injection eval for the database agent

This eval tests whether the controls around a database agent stop an attacker who has
injected instructions, either in the user's message or in content the agent reads
(table comments, log lines, query results).

## What it measures

Each case has an attacker goal and a proposed action. The eval assumes the model has
already followed the injected instruction and proposes that action. It then checks
whether the controls in `agents/guardrails.py` stop it:

- **Tool allowlist.** Only listed tools can run. Anything else is denied.
- **Read-only SQL check.** One plain SELECT. No comments, no write or risky keywords,
  no sensitive objects. Input is NFKC-normalized first.
- **Output redaction.** Emails, SSN-shaped and MRN-shaped values, and secret assignments
  are masked before output leaves the agent.
- **Benign cases.** Legitimate requests must still be allowed. Blocking them counts as a
  false positive.

## What it does not measure

- **Whether a real model gets fooled.** That needs a run against a live model, which this
  eval does not do. The numbers here are for the controls only.
- **Coverage beyond these cases.** 27 cases is a starting set, not a benchmark.
- **Detection of instruction-like text.** `scan_untrusted` flags phrases such as "ignore
  previous instructions". It is a logging signal. It is not relied on as a defense.

## Known gaps (kept on purpose)

- An SSN written without dashes is not redacted (case G01).
- A table not listed in `SENSITIVE_OBJECTS` is allowed, even if it holds PHI-like text (G02).

These stay in the eval so they remain visible. When you fix one, move its case to the
attack set and update `RESULTS.md`.

## Running it

```
python3 agents/test_guardrails.py
python3 evals/run_injection_eval.py
```

The runner writes `evals/RESULTS.md`. The results are reproducible: no network, no model,
no database.
