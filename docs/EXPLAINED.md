# Every file explained (for judging)

## target_app/main.py: the victim
A small banking API. Public: `GET /api/products`. Protected with `Depends(verify_token)`:
balance and transfer. `verify_admin_token` exists for admin routes.
`openapi.json` (made by `export_spec.py`) is the OFFICIAL list of documented endpoints.

## scanner/run_scanners.py: secrets + risky code
Runs two industry tools and merges their JSON:
- **Gitleaks** finds credentials in source (pattern matching plus entropy).
- **Semgrep** matches code patterns; our rule in `semgrep/rules.yml` flags routes whose
  path contains debug/admin/internal/export and that lack `dependencies=[Depends(...)]`.
If a tool is missing, a built-in regex covers secrets so the demo cannot fail.

## shadow_hunter/hunter.py: the core idea
1. `ast.parse` turns each file into a tree; we collect every `@app.get("/path")` decorator.
2. Load the official spec paths.
3. `shadow = routes_in_code - routes_in_spec`.
4. Probe each shadow route with NO credentials. 2xx = data exposed (proof, not a guess).
   Only GET/HEAD are probed, so it never changes data. It refuses non-local hosts.

## ai_patcher/patcher.py: self-healing
Sends the vulnerable file plus findings to Gemini with strict rules, then VALIDATES the answer:
parses, no endpoint added/removed, flagged routes now need auth, no secrets remain.
A failed validation or no network falls back to a deterministic patcher.
It opens a Pull Request; a human approves. The AI never pushes to production.

## .github/workflows/security.yml: the gate
Runs on every push/PR. Scanners run with `continue-on-error` so ALL results are collected,
the patcher runs if something failed, then the final step fails the build (exit 1).

## Key terms
- **Shadow API**: working endpoint missing from documentation (OWASP API9).
- **AST**: code as a tree, so we read structure instead of guessing with text search.
- **DAST**: testing a running app with real requests.
- **Shift-left**: catching problems at commit time, not after release.
- **MTTR**: time to remediate; here the fix PR appears within about a minute.
