import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import attack_mapper as am  # noqa: E402


class AttackMapperTests(unittest.TestCase):
    def setUp(self):
        self.catalog = am.load_catalog()

    def test_catalog_has_techniques_and_mappings(self):
        self.assertTrue(self.catalog["techniques"])
        ids = {t["id"] for t in self.catalog["techniques"]}
        for key, mapped in self.catalog["finding_map"].items():
            for tid in mapped:
                self.assertIn(tid, ids, "%s maps to unknown %s" % (key, tid))

    def test_map_findings_labels_known_and_unknown(self):
        rows = am.map_findings([
            {"finding": "bypassrls_role", "detail": "appadmin"},
            {"finding": "made_up_key", "detail": "x"},
        ], self.catalog)
        self.assertIn("T1078 Valid Accounts", rows[0]["techniques"])
        self.assertEqual(rows[1]["note"], "no mapping defined")

    def test_coverage_lists_untouched_techniques(self):
        rows = am.map_findings([{"finding": "no_backups", "detail": ""}], self.catalog)
        hit, miss = am.coverage(self.catalog, rows)
        self.assertEqual(hit, ["T1490"])
        self.assertIn("T1078", miss)

    def test_check_against_synthetic_bundle(self):
        bundle = {"objects": [
            {"type": "attack-pattern", "name": "Valid Accounts",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}]},
        ]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(bundle, fh)
            path = fh.name
        try:
            ok, problems = am.check_ids(self.catalog, am.stix_index(path))
            self.assertEqual(ok, ["T1078"])
            self.assertTrue(any("T1110 not found" in p for p in problems))
        finally:
            os.unlink(path)

    def test_revoked_objects_are_ignored(self):
        bundle = {"objects": [
            {"type": "attack-pattern", "name": "Old", "revoked": True,
             "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
        ]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(bundle, fh)
            path = fh.name
        try:
            self.assertNotIn("T9999", am.stix_index(path))
        finally:
            os.unlink(path)

    def test_subtechnique_parent_prefix_matches_official_name(self):
        self.assertTrue(am._same_name("Server Software Component: SQL Stored Procedures", "SQL Stored Procedures"))
        self.assertTrue(am._same_name("Valid Accounts", "Valid Accounts"))
        self.assertFalse(am._same_name("Brute Force", "Valid Accounts"))


if __name__ == "__main__":
    unittest.main()
