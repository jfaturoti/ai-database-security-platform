# Changes in this revision

- `docs/RUNBOOK.md`: replaced the Windows user name, machine name and personal paths with
  placeholders (`C:\Users\<you>\...`).
- `requirements.txt`: pinned to tested versions (crewai 1.15.54, psycopg2-binary 2.9.13).
  With those versions the agent builds its crew, and the posture snapshot and findings run
  correctly against PostgreSQL 16.
- ATT&CK mapping confirmed against Enterprise ATT&CK 20.1: all 9 curated IDs now pass `--check`.
  - T1562 Impair Defenses was revoked in favor of T1685 Disable or Modify Tools; the
    `audit_extension_not_loaded` finding now maps to T1685.
  - `--check` reported false mismatches for sub-techniques because ATT&CK names them without the
    parent ("SQL Stored Procedures"). The check now accepts the "Parent: Sub" form, with a new unit test.
  - README and threat model updated to say the IDs are confirmed.
