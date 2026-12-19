#!/usr/bin/env python
# -*- coding: ascii -*-
# ---------------------------------------------------------------------------
# example_dba_bot.py
# Life made simple with Automation by John F.
# Date: 11-23-25
# AI DBA Agent (CrewAI + Ollama)
#
# RUN ON: WINDOWS ANALYST HOST, inside the venv:
#     C:\crewai-threat-hunt\.venv
#
# WHAT IT DOES
#   1) DETECT  - connects to the Rocky Linux target as the least-privilege
#                role 'example_dba_bot' and pulls a compact, read-only
#                posture snapshot (connections, superusers, schemas).
#   2) DECIDE  - hands that snapshot to a LOCAL model (Ollama) via CrewAI and
#                asks a security-minded DBA agent to summarize and flag risk.
#
# SECURITY DESIGN
#   The agent connects as 'example_dba_bot', which holds only the built-in
#   'pg_monitor' role. It can read monitoring views but CANNOT read a single
#   patient row. If this agent were ever compromised, the blast radius is
#   posture metadata - not PHI. That is the whole point.
#
# STYLE
#   ASCII-only, no f-strings, %-style formatting, CrewAI needs Python 3.10-3.13.
#   Save this file and run it. Do NOT paste it into PowerShell line by line.
#     (.venv) PS C:\crewai-threat-hunt> python example_dba_bot.py
# ---------------------------------------------------------------------------

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import psycopg2
except ImportError:
    sys.stderr.write("Missing dependency. Run: pip install psycopg2-binary\n")
    raise

try:
    from crewai import Agent, Task, Crew, LLM
    from crewai.tools import tool
except ImportError:
    sys.stderr.write("Missing dependency. Run: pip install crewai\n")
    raise


# --- connection to the TARGET plane (Rocky Linux, PostgreSQL 18) ------------
# The agent uses the least-privilege monitoring role. No PHI access by design.
TARGET = {
    "host": "127.0.0.1",
    "port": 5432,
    "dbname": "appdb",
    "user": "example_dba_bot",
    "password": os.environ.get("EXAMPLE_DB_PASSWORD", ""),
    "connect_timeout": 10,
}

# --- local model served by Ollama on THIS Windows host ----------------------
OLLAMA_MODEL = "ollama/qwen3:14b"
OLLAMA_URL = "http://localhost:11434"


def _fetch_posture():
    """Run three small READ-ONLY queries and return a dict of counts/names.

    Every query here reads only catalog / monitoring views that pg_monitor is
    allowed to see. None of them touch example.patients or any PHI table.
    """
    facts = {}
    conn = None
    try:
        conn = psycopg2.connect(**TARGET)
        conn.set_session(readonly=True, autocommit=True)
        cur = conn.cursor()

        # 1) how many sessions are connected to appdb right now?
        cur.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = %s",
            ("appdb",),
        )
        facts["active_connections"] = cur.fetchone()[0]

        # 2) role posture: superusers and RLS-bypassers (names only)
        cur.execute(
            "SELECT rolname, rolsuper, rolbypassrls "
            "FROM pg_roles "
            "WHERE rolsuper OR rolbypassrls "
            "ORDER BY rolsuper DESC, rolbypassrls DESC"
        )
        priv_roles = cur.fetchall()
        facts["superusers"] = [r[0] for r in priv_roles if r[1]]
        facts["bypassrls"] = [r[0] for r in priv_roles if r[2] and not r[1]]

        # 3) which schemas exist (the security boundaries)?
        cur.execute(
            "SELECT nspname FROM pg_namespace "
            "WHERE nspname NOT LIKE 'pg_%%' AND nspname <> 'information_schema' "
            "ORDER BY nspname"
        )
        facts["schemas"] = [r[0] for r in cur.fetchall()]

        cur.close()
    finally:
        if conn is not None:
            conn.close()
    return facts


def _format_snapshot(facts):
    """Turn the facts dict into a small, clean block of text for the LLM.

    Clean signal in, clean judgment out: counts and names, nothing else.
    """
    lines = []
    lines.append("Example appdb posture snapshot")
    lines.append("active_connections=%d" % facts.get("active_connections", 0))
    lines.append("superusers=%s" % (", ".join(facts.get("superusers", [])) or "none"))
    lines.append("bypassrls_roles=%s" % (", ".join(facts.get("bypassrls", [])) or "none"))
    lines.append("schemas=%s" % (", ".join(facts.get("schemas", [])) or "none"))
    return "\n".join(lines)


import gateway  # noqa: E402  (every tool call goes through the gateway)

_GATEWAY = gateway.Gateway(
    {"db_posture_snapshot": lambda args: _format_snapshot(_fetch_posture())},
    audit_path=os.environ.get("EXAMPLE_AUDIT_LOG") or None,
)


@tool("db_posture_snapshot")
def db_posture_snapshot():
    """Return a compact, read-only security-posture snapshot of the Example
    appdb database: active connection count, privileged roles, and schema list.
    Contains NO patient data."""
    return _GATEWAY.call("db_posture_snapshot", {})


def build_crew():
    """Wire up the single-agent crew: LLM -> Agent -> Task -> Crew."""
    llm = LLM(model=OLLAMA_MODEL, base_url=OLLAMA_URL, temperature=0.2)

    dba = Agent(
        role="Example DBA Assistant",
        goal=(
            "Assess the security posture of the Example appdb database from a "
            "read-only snapshot and flag anything a cyber DBA should review."
        ),
        backstory=(
            "You are a careful, security-minded PostgreSQL DBA for a HIPAA "
            "regulated hospital. You prize least privilege and you never "
            "assume a privileged role is safe just because it exists."
        ),
        tools=[db_posture_snapshot],
        llm=llm,
        verbose=True,
        allow_delegation=False,
    )

    task = Task(
        description=(
            "Call the db_posture_snapshot tool exactly once. Then, using only "
            "its output, write a posture summary of at most 8 bullet points. "
            "For each privileged role, state whether it looks EXPECTED or is a "
            "FINDING to review, and recommend one remediation per finding. "
            "Do not invent data that is not in the snapshot."
        ),
        expected_output=(
            "A short plain-English posture report: connection summary, a verdict "
            "on each privileged role, schema inventory, and recommendations."
        ),
        agent=dba,
    )

    return Crew(agents=[dba], tasks=[task], verbose=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only PostgreSQL posture agent")
    ap.add_argument("--findings-out", help="also write findings JSON for attack_mapper.py")
    ap.add_argument("--no-llm", action="store_true", help="collect and write findings only; skip the model")
    args = ap.parse_args(argv)

    # Fail fast with a clear message if the target is unreachable.
    try:
        snapshot = _fetch_posture()
    except psycopg2.OperationalError as exc:
        sys.stderr.write("Could not reach the target database.\n")
        sys.stderr.write("Check: VM is up, 5432 reachable, pg_hba allows this host,\n")
        sys.stderr.write("and the example_dba_bot role exists with pg_monitor.\n")
        sys.stderr.write("Detail: %s\n" % exc)
        return 1

    print("DETECT - raw snapshot gathered as example_dba_bot (pg_monitor):")
    print(_format_snapshot(snapshot))
    print("")

    if args.findings_out:
        import posture_findings
        posture_findings.write_findings(posture_findings.findings_from_facts(snapshot), args.findings_out)
        print("wrote findings to " + args.findings_out)

    if args.no_llm:
        return 0
    print("DECIDE - handing the snapshot to the local model via CrewAI...")
    print("")

    crew = build_crew()
    result = crew.kickoff()

    print("")
    print("=" * 60)
    print("Example DBA Assistant - posture report")
    print("=" * 60)
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
