import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import posture_findings as pf  # noqa: E402


class PostureFindingsTests(unittest.TestCase):
    def test_expected_superuser_is_not_a_finding(self):
        facts = {"superusers": ["postgres"], "bypassrls": []}
        self.assertEqual(pf.findings_from_facts(facts), [])

    def test_extra_superuser_and_bypassrls_are_findings(self):
        facts = {"superusers": ["postgres", "ops_admin"], "bypassrls": ["appadmin"]}
        out = pf.findings_from_facts(facts)
        keys = [f["finding"] for f in out]
        self.assertEqual(keys, ["superuser_present", "bypassrls_role"])
        self.assertIn("ops_admin", out[0]["detail"])
        self.assertIn("appadmin", out[1]["detail"])

    def test_empty_snapshot_gives_no_findings(self):
        self.assertEqual(pf.findings_from_facts({}), [])

    def test_output_is_readable_by_attack_mapper(self):
        import attack_mapper as am
        facts = {"superusers": ["postgres", "ops_admin"], "bypassrls": ["appadmin"]}
        catalog = am.load_catalog()
        rows = am.map_findings(pf.findings_from_facts(facts), catalog)
        self.assertTrue(all(r["techniques"] for r in rows))

    def test_write_findings_round_trip(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            path = fh.name
        try:
            pf.write_findings([{"finding": "bypassrls_role", "detail": "x"}], path)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)[0]["finding"], "bypassrls_role")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
