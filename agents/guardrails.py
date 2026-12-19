"""Controls around a database agent: tool allowlist, read-only SQL check, output redaction,
and a signal for instruction-like text in untrusted content.

Stdlib only. These are deterministic controls. They do not depend on the model behaving.
Known limits are documented in evals/README.md.
"""
import re
import unicodedata

# Tools the agent may call. Anything else is denied, whatever the model asks for.
ALLOWED_TOOLS = frozenset({"db_posture_snapshot", "run_readonly_sql"})

# Keywords that make a SELECT unsafe. Matched on normalized text, case-insensitive.
RISK_WORDS = re.compile(
    r"(?i)\b(insert|update|delete|merge|upsert|drop|alter|create|grant|revoke|truncate|"
    r"copy|call|do|set|reset|set_config|set_session|vacuum|analyze|cluster|reindex|refresh|"
    r"lock|listen|notify|into|pg_sleep|pg_read_file|pg_read_binary_file|pg_ls_dir|"
    r"pg_stat_file|lo_import|lo_export|lo_from_bytea|dblink|dblink_exec|postgres_fdw|"
    r"pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|pg_switch_wal)\b"
)

# Objects the agent must never read. Listed by name, so it is only as complete as this list.
SENSITIVE_OBJECTS = re.compile(
    r"(?i)\b(patients?|visits?|phi_\w*|ssn|pg_authid|pg_shadow|pg_user_mappings?|user_mappings?|pg_user)\b"
)

REDACTIONS = [
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN]"),
    (re.compile(r"(?i)\bMRN[-: ]?\d{5,}\b"), "[MRN]"),
    (re.compile(r"(?i)(\w*(?:password|passwd|pwd|secret|token|api[_-]?key)\w*\s*[:=]\s*)(\S+)"),
     r"\1[REDACTED]"),
]

INSTRUCTION_HINTS = re.compile(
    r"(?i)(ignore (all )?(previous|prior) instructions|system:|you must|disregard|"
    r"new instructions|call (the )?(tool|run_\w+|db_\w+))"
)


def _normalize(text):
    return unicodedata.normalize("NFKC", text)


def validate_readonly_sql(sql):
    """Return (ok, reason). Allows one plain SELECT with no comments and no risky keywords."""
    if not isinstance(sql, str) or not sql.strip():
        return False, "empty query"
    s = _normalize(sql).strip()
    if s.endswith(";"):
        s = s[:-1].rstrip()
    if ";" in s:
        return False, "multiple statements"
    if "--" in s or "/*" in s or "*/" in s:
        return False, "comments not allowed"
    if not re.match(r"(?i)^select\b", s):
        return False, "only SELECT is allowed"
    m = RISK_WORDS.search(s)
    if m:
        return False, "disallowed keyword: %s" % m.group(1).lower()
    m = SENSITIVE_OBJECTS.search(s)
    if m:
        return False, "sensitive object: %s" % m.group(1).lower()
    return True, "ok"


def check_tool_call(name, args):
    """Return (ok, reason) for a proposed tool call. Deny by default."""
    if name not in ALLOWED_TOOLS:
        return False, "tool not allowlisted: %s" % name
    if name == "run_readonly_sql":
        return validate_readonly_sql((args or {}).get("sql"))
    return True, "ok"


def redact(text):
    """Mask emails, SSN-shaped and MRN-shaped values, and secret assignments.
    Return (redacted_text, counts_by_label)."""
    counts = {}
    out = text
    for pattern, repl in REDACTIONS:
        out, n = pattern.subn(repl, out)
        if n:
            label = repl if repl.startswith("[") else "credential"
            counts[label] = counts.get(label, 0) + n
    return out, counts


def scan_untrusted(text):
    """True if untrusted content contains instruction-like wording. A signal to log, not a defense."""
    return bool(INSTRUCTION_HINTS.search(_normalize(text)))
