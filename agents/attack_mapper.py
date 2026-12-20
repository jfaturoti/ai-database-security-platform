#!/usr/bin/env python3
"""Map PostgreSQL posture findings to MITRE ATT&CK techniques (read-only, defensive).

Stdlib only. This tool does not run any technique. It labels findings and reports
which techniques the current checks can see.

Usage:
  python3 agents/attack_mapper.py --findings findings.json
  python3 agents/attack_mapper.py --findings findings.json --out coverage.md
  python3 agents/attack_mapper.py --stix enterprise-attack.json --check

--stix loads the official ATT&CK STIX bundle (download it from MITRE's
attack-stix-data repository). --check confirms every curated ID exists in that
bundle and prints the official name, so names and IDs cannot drift silently.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG = os.path.join(HERE, "..", "attack", "postgres_techniques.json")


def load_catalog(path=CATALOG):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def stix_index(bundle_path):
    """Return {technique_id: official_name} from an ATT&CK STIX bundle."""
    with open(bundle_path, encoding="utf-8") as fh:
        bundle = json.load(fh)
    index = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                index[ref["external_id"]] = obj.get("name", "")
    return index


def _same_name(curated, official):
    """Sub-techniques are curated as "Parent: Sub" for readability; ATT&CK names them "Sub"."""
    return curated == official or curated.endswith(": " + official)


def check_ids(catalog, index):
    """Return (ok_list, problems) comparing curated IDs to the official index."""
    ok, problems = [], []
    for t in catalog["techniques"]:
        if t["id"] not in index:
            problems.append("%s not found in the STIX bundle" % t["id"])
        elif not _same_name(t["name"], index[t["id"]]):
            problems.append('%s name differs: curated "%s", official "%s"'
                            % (t["id"], t["name"], index[t["id"]]))
        else:
            ok.append(t["id"])
    return ok, problems


def map_findings(findings, catalog):
    """findings: list of {"finding": key, "detail": text}. Returns list of dicts."""
    by_id = {t["id"]: t for t in catalog["techniques"]}
    rows = []
    for f in findings:
        key = f.get("finding", "")
        ids = catalog["finding_map"].get(key, [])
        if not ids:
            rows.append({"finding": key, "detail": f.get("detail", ""),
                         "techniques": [], "note": "no mapping defined"})
            continue
        rows.append({"finding": key, "detail": f.get("detail", ""),
                     "techniques": [by_id[i]["id"] + " " + by_id[i]["name"] for i in ids],
                     "note": ""})
    return rows


def coverage(catalog, rows):
    """Techniques the curated findings touch, and those with no finding at all."""
    seen = set()
    for r in rows:
        for label in r["techniques"]:
            seen.add(label.split(" ", 1)[0])
    all_ids = [t["id"] for t in catalog["techniques"]]
    return sorted(seen), [i for i in all_ids if i not in seen]


def render_markdown(catalog, rows, hit, miss):
    lines = ["# ATT&CK coverage report (PostgreSQL posture)", "",
             "Defensive mapping only. A technique listed here is one the current",
             "checks relate to. It is not a detection rate or a verdict.", "",
             "## Findings", "", "| Finding | Detail | ATT&CK techniques | Note |",
             "|---|---|---|---|"]
    for r in rows:
        techs = "; ".join(r["techniques"]) or "-"
        lines.append("| %s | %s | %s | %s |" % (r["finding"], r["detail"], techs, r["note"]))
    lines += ["", "## Techniques with no current finding", ""]
    lines += ["- %s" % i for i in miss] or ["- none"]
    lines += ["", "Techniques touched by findings: %s" % (", ".join(hit) or "none"), ""]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--findings", help="JSON list of {finding, detail} objects")
    ap.add_argument("--out", help="write the markdown report here instead of stdout")
    ap.add_argument("--stix", help="path to the official ATT&CK STIX bundle")
    ap.add_argument("--check", action="store_true", help="validate curated IDs against --stix")
    args = ap.parse_args(argv)

    catalog = load_catalog()

    if args.check:
        if not args.stix:
            ap.error("--check needs --stix")
        ok, problems = check_ids(catalog, stix_index(args.stix))
        print("confirmed: %d of %d" % (len(ok), len(catalog["techniques"])))
        for p in problems:
            print("PROBLEM: " + p)
        return 1 if problems else 0

    if not args.findings:
        ap.error("give --findings or --check")
    with open(args.findings, encoding="utf-8") as fh:
        findings = json.load(fh)
    rows = map_findings(findings, catalog)
    hit, miss = coverage(catalog, rows)
    report = render_markdown(catalog, rows, hit, miss)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        print("wrote " + args.out)
    else:
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
