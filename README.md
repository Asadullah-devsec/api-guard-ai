# API-Guard AI

Autonomous Shadow API discovery and self-healing DevSecOps shield.

API-Guard AI is a CI/CD security gate. On every push it scans for leaked secrets
and insecure routes, finds **undocumented ("shadow") API endpoints** by comparing
the source code with the official OpenAPI spec, **probes them like an attacker** to
prove whether data is exposed, blocks the deployment, and uses an LLM to open a
**Pull Request with a validated fix** for human review.

Maps to: OWASP API1:2023 (BOLA), API2:2023 (Broken Authentication),
API9:2023 (Improper Inventory Management).

## How it works

```
git push -> GitHub Actions
   1. Gitleaks + Semgrep      secrets and routes without auth
   2. Shadow API Hunter       code routes - official spec = shadow APIs, then live probe
   3. Gate                    any blocking finding -> pipeline fails (exit 1)
   4. AI Patcher              Gemini patch -> validation -> Pull Request
```

## Project structure

| Path | Purpose |
|---|---|
| `target_app/` | Demo FastAPI banking app, official `openapi.json`, Dockerfile |
| `scanner/` | Gitleaks + Semgrep wrapper producing one unified report |
| `semgrep/` | Custom Semgrep rule: sensitive route without authentication |
| `shadow_hunter/` | AST route extraction, spec diff, live probe |
| `ai_patcher/` | Gemini patch generation, safety validation, PR bot |
| `demo/` | Script that simulates the developer mistake |
| `.github/workflows/` | The security gate |
| `docs/` | Architecture, explanations, judge Q&A, notes |

## Run locally (Ubuntu / WSL2)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt semgrep
# Gitleaks: see docs/ARCHITECTURE.md (optional, a built-in fallback exists)

make app          # terminal 1: starts the target app on :8000
make scan         # terminal 2: secrets + static analysis
make hunt         # shadow API hunter
make mistake      # simulate the developer mistake, then scan + hunt again
make patch        # generate the fix (set GEMINI_API_KEY for Gemini)
```

Only probe systems you own. The hunter refuses non-local targets unless
`--allow-remote` is passed.
