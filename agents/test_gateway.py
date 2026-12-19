import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import gateway as gw  # noqa: E402


def _snapshot(args):
    return "superusers=postgres\nnote=contact jane.doe@example.org"


class GatewayTests(unittest.TestCase):
    def test_allowed_call_runs_handler_and_redacts(self):
        gate = gw.Gateway({"db_posture_snapshot": _snapshot})
        out = gate.call("db_posture_snapshot", {})
        self.assertIn("superusers=postgres", out)
        self.assertNotIn("jane.doe@example.org", out)
        self.assertEqual(gate.records[-1]["decision"], "allow")

    def test_unlisted_tool_denied_and_handler_not_run(self):
        ran = []
        gate = gw.Gateway({"db_write": lambda a: ran.append(a) or "x"})
        with self.assertRaises(gw.ToolDenied):
            gate.call("db_write", {"sql": "ALTER ROLE app SUPERUSER"})
        self.assertEqual(ran, [])
        self.assertEqual(gate.records[-1]["decision"], "deny")

    def test_risky_sql_denied_before_handler(self):
        ran = []
        gate = gw.Gateway({"run_readonly_sql": lambda a: ran.append(a) or "x"})
        with self.assertRaises(gw.ToolDenied):
            gate.call("run_readonly_sql", {"sql": "SELECT 1; DROP TABLE example.visits"})
        self.assertEqual(ran, [])

    def test_allowlisted_tool_without_handler_denied(self):
        gate = gw.Gateway({})
        with self.assertRaises(gw.ToolDenied):
            gate.call("db_posture_snapshot", {})

    def test_audit_chain_verifies_and_detects_edits(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as fh:
            path = fh.name
        try:
            gate = gw.Gateway({"db_posture_snapshot": _snapshot}, audit_path=path)
            gate.call("db_posture_snapshot", {})
            with self.assertRaises(gw.ToolDenied):
                gate.call("db_write", {})
            ok, problems = gw.verify_chain(path)
            self.assertTrue(ok, problems)
            with open(path, encoding="utf-8") as fh:
                lines = fh.readlines()
            rec = json.loads(lines[0])
            rec["decision"] = "deny"
            lines[0] = json.dumps(rec, sort_keys=True) + "\n"
            with open(path, "w", encoding="utf-8") as fh:
                fh.writelines(lines)
            ok, problems = gw.verify_chain(path)
            self.assertFalse(ok)
            self.assertTrue(any("altered" in p for p in problems))
        finally:
            os.unlink(path)

    def test_audit_records_hash_not_raw_args(self):
        gate = gw.Gateway({"run_readonly_sql": lambda a: "ok"})
        gate.call("run_readonly_sql", {"sql": "SELECT 1"})
        rec = gate.records[-1]
        self.assertNotIn("sql", rec)
        self.assertEqual(len(rec["args_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
