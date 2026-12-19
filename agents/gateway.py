"""Single gateway for agent tool calls.

Every tool call goes through Gateway.call(), which:
  1. checks the allowlist and the read-only SQL rules (guardrails.check_tool_call),
  2. runs the handler only if allowed,
  3. redacts the handler's output before it returns to the model,
  4. appends a hash-chained audit record (verify with verify_chain).

Stdlib only, so it can be tested without CrewAI or a database.
The audit chain makes edits and deletions visible. It does not stop someone who can
rewrite the whole file; anchoring the last hash off-host is the next step.
"""
import hashlib
import json
import time

import guardrails as g

GENESIS = "0" * 64


class ToolDenied(Exception):
    pass


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Gateway:
    def __init__(self, handlers, audit_path=None):
        self.handlers = dict(handlers)
        self.audit_path = audit_path
        self.records = []          # in-memory copy, for tests and reports
        self._prev = GENESIS

    def _audit(self, entry):
        body = dict(entry, ts=round(time.time(), 3), prev=self._prev)
        line = json.dumps(body, sort_keys=True)
        digest = _sha(line)
        self._prev = digest
        record = dict(body, hash=digest)
        self.records.append(record)
        if self.audit_path:
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")

    def call(self, name, args=None):
        args = args or {}
        args_digest = _sha(json.dumps(args, sort_keys=True))
        ok, reason = g.check_tool_call(name, args)
        if ok and name not in self.handlers:
            ok, reason = False, "no handler for tool: %s" % name
        if not ok:
            self._audit({"tool": name, "decision": "deny", "reason": reason, "args_sha256": args_digest})
            raise ToolDenied(reason)
        raw = self.handlers[name](args)
        out, counts = g.redact(raw)
        self._audit({"tool": name, "decision": "allow", "reason": "ok",
                     "redacted": counts, "args_sha256": args_digest})
        return out


def verify_chain(path):
    """Return (ok, problems). Recomputes each record's hash and checks each prev link."""
    problems = []
    prev = GENESIS
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            record = json.loads(raw)
            digest = record.pop("hash", None)
            if record.get("prev") != prev:
                problems.append("line %d: chain link broken" % n)
            if _sha(json.dumps(record, sort_keys=True)) != digest:
                problems.append("line %d: record altered" % n)
            prev = digest
    return (not problems), problems
