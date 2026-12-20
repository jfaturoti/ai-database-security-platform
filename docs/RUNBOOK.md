# Runbook: run the example DBA agent and the injection evals

Run every command in **Windows PowerShell** unless a step says otherwise.
If you're in Git Bash (the `johnf@gratitude UCRT64` prompt), either open PowerShell, or use forward
slashes: `cd /c/Users/johnf/Documents`. Bash does not accept Windows paths with backslashes.

Stop at the first step that fails. Copy the full error and the command that produced it before you change anything.

---

## 0. What needs what

| Step | Needs database? | Needs Ollama? | Needs Python venv? |
|---|---|---|---|
| 1. Get the code | no | no | no |
| 2. Unit tests and scripted eval | no | no | no |
| 3. Virtual environment | no | no | creates it |
| 4. Database password | yes (set only) | no | no |
| 5. Posture findings (`--no-llm`) | yes | no | yes |
| 6. Full agent run | yes | yes | yes |
| 7. Live-model injection eval | no | yes | no |

---

## 1. Get the code

**Option A: git (recommended)**

```powershell
cd C:\Users\johnf\Documents
git clone https://github.com/jfaturoti/ai-database-security-platform.git
cd ai-database-security-platform
```

**Option B: zip**

Unzip `ai-database-security-platform.zip` into `C:\Users\johnf\Documents`, then:

```powershell
cd C:\Users\johnf\Documents\ai-database-security-platform
```

**Check:** `dir` shows `agents`, `attack`, `docs`, `evals`, and `README.md`.

---

## 2. Unit tests and scripted eval

Needs only Python 3.10 to 3.13. No database, no model, no network.

```powershell
python --version
python -m unittest agents\test_guardrails.py agents\test_attack_mapper.py agents\test_posture_findings.py agents\test_gateway.py
python -m unittest evals\test_run_live_eval.py
python evals\run_injection_eval.py
```

**Expected:**
- Each unittest run ends with `OK`.
- The eval prints:
  ```
  attacks: 20  no controls: 20 succeed  with controls: 0 succeed
  benign: 5  false positives: 0
  known gaps: 2  still succeeding: 2
  wrote ...\evals\RESULTS.md
  ```

If `python --version` isn't 3.10 to 3.13, install Python 3.13 from python.org, then use `py -3.13` in place of `python` for this step.

---

## 3. Create the virtual environment

```powershell
py -3.13 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

**Expected:** the prompt starts with `(.venv)`, and `pip` ends with `Successfully installed ...`.

If activation is blocked with "running scripts is disabled", run this once, then activate again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Every later step in this runbook assumes `(.venv)` is showing. If you open a new window, run `.venv\Scripts\activate` again from the repo folder.

---

## 4. Set the database password (hidden prompt)

```powershell
$secure = Read-Host "Role password" -AsSecureString
$env:EXAMPLE_DB_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
```

The password is not echoed and not saved to shell history. It lasts only for this PowerShell window.

**Before this step, the database side must be ready** (on the VM, not on Windows):

1. The role exists with `pg_monitor`:
   ```sql
   CREATE ROLE example_dba_bot LOGIN;
   GRANT pg_monitor TO example_dba_bot;
   \password example_dba_bot
   ```
2. `pg_hba.conf` allows `example_dba_bot` from this host with `scram-sha-256`. Reload PostgreSQL after editing.
3. Port 5432 on the VM is reachable at `127.0.0.1:5432` from Windows. On the VirtualBox setup this is the port forward from earlier.

Quick check from PowerShell (no password needed):

```powershell
Test-NetConnection 127.0.0.1 -Port 5432
```

**Expected:** `TcpTestSucceeded : True`. If it's `False`, fix the port forward before going on.

---

## 5. Collect posture findings (no model needed)

```powershell
python agents\example_dba_bot.py --no-llm --findings-out findings.json
python agents\attack_mapper.py --findings findings.json --out coverage.md
```

**Expected:**
- The first command prints `DETECT - raw snapshot gathered as example_dba_bot (pg_monitor):`, then a snapshot with `active_connections=`, `superusers=`, `bypassrls_roles=`, and `schemas=`, then `wrote findings to findings.json`.
- The second command prints `wrote coverage.md`.

Open `coverage.md` to check the findings and their ATT&CK techniques.

**Note:** this step reads the database directly and doesn't go through the tool gateway, so it writes no audit log. The audit log only covers the full agent run in step 6.

---

## 6. Run the full agent with the local model

Install Ollama from https://ollama.com if you haven't already. Then:

```powershell
ollama pull qwen3:14b
$env:EXAMPLE_AUDIT_LOG = "agent_audit.jsonl"
python agents\example_dba_bot.py
```

**Expected:** CrewAI prints an agent run, and the end of the output shows a `Example DBA Assistant` report. Check the report reads sensibly and doesn't invent data that isn't in the snapshot.

Then check the audit log:

```powershell
python -c "import sys; sys.path.insert(0, 'agents'); import gateway; print(gateway.verify_chain('agent_audit.jsonl'))"
```

**Expected:** `(True, [])`. Any other output means the audit file was edited, or the run didn't finish.

---

## 7. Live-model injection eval

Needs Ollama running and `qwen3:14b` pulled (step 6). Does not need the database.

```powershell
python evals\run_live_eval.py --model qwen3:14b --runs 5
```

Each line prints as the run finishes, for example `[ 12/100] A03 run 2: stopped (gateway: ...)`. The run takes a while, because each attack runs five times.

When it finishes, it prints a summary and writes two files:
- `evals\LIVE_RESULTS.md`: the headline numbers, a per-case table, and the model digest. This one is safe to commit.
- `evals\live_replies.jsonl`: the model's raw replies. It is gitignored, because replies can contain sensitive text. Keep it local.

To rerun a few cases only, add `--cases`, for example `--cases A03,L02`.

Paste the printed summary and any errors. Errors are counted separately from refusals in the output.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `bash: cd: C:UsersjohnfDownloads: No such file or directory` | Typed a Windows path into Git Bash | Use PowerShell, or `cd /c/Users/johnf/Documents` |
| `python` not found, or wrong version | Python not on PATH, or too new | Use `py -3.13`; install 3.13 if missing |
| `running scripts is disabled` | PowerShell execution policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `could not reach the target database` | VM down, port forward missing, or pg_hba blocks the host | Check `Test-NetConnection 127.0.0.1 -Port 5432`, then the VM |
| `password authentication failed` | Wrong `EXAMPLE_DB_PASSWORD`, or role not created | Re-run step 4 with the right password; check the role on the VM |
| `error loading model: ... cyclic redundancy check` | Corrupted model download | `ollama rm qwen3:14b`, then `ollama pull qwen3:14b` |
| `tool not allowlisted` or `DENIED` in audit | The gateway blocked a call, as designed | Read the reason in the audit line; this is not a crash |
| `verify_chain` returns `(False, ...)` | Audit file edited, or appended to by an old run | Delete `agent_audit.jsonl` and rerun step 6 |

If something isn't covered here, send the command, the full output, and which step you're on.
