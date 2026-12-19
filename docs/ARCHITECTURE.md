# Architecture

```
Developer push
    |
    v
GitHub Actions (.github/workflows/security.yml)
    |-- start target app (staging)
    |-- scanner/run_scanners.py   -> reports/scan.json    (Gitleaks + Semgrep)
    |-- shadow_hunter/hunter.py   -> reports/shadow.json  (AST diff + live probe)
    |-- ai_patcher/patcher.py     -> patched file -> branch fix/api-guard-* -> Pull Request
    '-- gate: any blocking finding => exit 1 (deployment blocked)
```

## Blocking policy
- Hardcoded secret: blocking.
- Sensitive route without authentication (Semgrep): blocking.
- Shadow API with proven exposure (probe returns 2xx): blocking.
- Shadow API that rejects the probe (401/403): warning only (still undocumented, but protected).

## Install Gitleaks (WSL2)
```bash
curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz | tar -xz gitleaks
sudo mv gitleaks /usr/local/bin/ && gitleaks version
```

## GitHub setup for the PR bot
1. Repo -> Settings -> Actions -> General -> Workflow permissions: **Read and write**, and tick
   **Allow GitHub Actions to create and approve pull requests**.
2. Repo -> Settings -> Secrets and variables -> Actions: add `GEMINI_API_KEY`.
3. Pull Requests opened with the default `GITHUB_TOKEN` do not trigger new workflow runs
   (GitHub's loop protection). To have the pipeline re-run automatically on the fix PR,
   add a Personal Access Token (repo scope) as secret `PR_BOT_TOKEN`.
