# Judge Q&A

**What if the AI patch breaks the app or hallucinates?**
Four automatic checks (valid syntax, no endpoints added/removed, auth present, no secrets) run before
any PR. The patch goes through a Pull Request, the pipeline re-runs, and a human approves.

**Is probing legal?**
Only against our own staging app. The hunter refuses non-local targets by default and sends only GET/HEAD.

**Why not just use Gitleaks and Semgrep?**
They find patterns but do not know which routes are undocumented, do not prove exploitability,
and do not fix anything. We add inventory diffing, active verification and remediation.

**What about runtime-generated endpoints?**
Static AST sees only routes written in code. Phase 2: API gateway log analysis or eBPF traffic monitoring.

**What about other frameworks (Flask, Express)?**
Flask uses the same decorator style (`@app.route`); extraction is one function to extend.
Other languages need their own parser.

**How is a false positive handled?**
Shadow routes that reject the probe are warnings, not blockers. Only proven exposure blocks.

**Limitations (be honest):**
The auth check is a heuristic on `Depends(...)` names; the live probe is the ground truth.
Only decorator-style routes on one line are auto-patched; the AI path handles other cases.
