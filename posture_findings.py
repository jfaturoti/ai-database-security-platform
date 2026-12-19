"""Turn a posture snapshot into findings for attack_mapper.py.

Pure Python, no database or CrewAI imports, so it can be tested anywhere.
Only findings the snapshot can actually show are produced here. Others (RLS off,
no backups, audit extension not loaded) need separate checks and are not guessed.
"""
import json

# Roles that are expected to be superuser on a standard PostgreSQL install.
EXPECTED_SUPERUSERS = {"postgres"}


def findings_from_facts(facts, expected_superusers=EXPECTED_SUPERUSERS):
    """facts: the dict returned by _fetch_posture(). Returns a list of finding dicts."""
    findings = []
    for role in facts.get("superusers", []):
        if role not in expected_superusers:
            findings.append({"finding": "superuser_present",
                             "detail": "role %s is superuser" % role})
    for role in facts.get("bypassrls", []):
        findings.append({"finding": "bypassrls_role",
                         "detail": "role %s has BYPASSRLS" % role})
    return findings


def write_findings(findings, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=2)
        fh.write("\n")
