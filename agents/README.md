# DBA posture agent (example)

A read-only PostgreSQL posture check. It connects as a least-privilege monitoring role, takes a small snapshot of connections, privileged roles, and schemas, and asks a local model (Ollama) to summarize it and flag anything to review.

## What it can see

The role needs only the built-in `pg_monitor` role. It reads catalog and monitoring views, not table data. Use a dedicated role for this, not a superuser or an application role.

## Setup (Windows, Python 3.10 to 3.13)

CrewAI requires Python 3.10 to 3.13.

```
py -3.13 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
set EXAMPLE_DB_PASSWORD=your-role-password
ollama pull qwen3:14b
python agents\example_dba_bot.py
```

Run the lines one at a time in PowerShell or cmd, or save them as a script. Do not paste the whole block into PowerShell line by line.

## Settings to check

- `TARGET` in `example_dba_bot.py` holds the host, port, database, and role. Change them for your environment.
- `OLLAMA_MODEL` and `OLLAMA_URL` point at the local model.
- The password comes from `EXAMPLE_DB_PASSWORD`, never from the file.

## Limits

- The snapshot is metadata only. It doesn't read patient or application rows.
- The model's report is a draft for a human to review. It is not a verdict and should not drive access decisions by itself.
- This has not been run against a live database in this repo yet.
