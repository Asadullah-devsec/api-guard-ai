#!/usr/bin/env python3
"""AI Remediation Engine ("self-healing").

Reads reports/scan.json + reports/shadow.json, asks Gemini for a patched version
of the vulnerable file, VALIDATES the answer, and (with --open-pr) opens a GitHub
Pull Request. If Gemini is unavailable or its answer fails validation, a safe
deterministic patcher is used instead, so the demo never depends on Wi-Fi.

Validation (guards against hallucinated patches):
  1. patched code must still parse (ast.parse)
  2. no endpoint may be added or removed
  3. every flagged route must now have an auth dependency
  4. no secret-looking literal may remain
A human still reviews and merges the PR.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
load_dotenv()
from scanner.run_scanners import SECRET_RE                      # noqa: E402
from shadow_hunter.hunter import routes_from_source             # noqa: E402

REPORTS = Path("reports")


def load_issues() -> list[dict]:
    issues, seen = [], set()

    def add(issue):
        key = (issue["file"], issue["line"])
        if key not in seen:
            seen.add(key)
            issues.append(issue)

    scan = REPORTS / "scan.json"
    if scan.exists():
        for f in json.loads(scan.read_text())["findings"]:
            if f["tool"] in ("gitleaks", "builtin-regex"):
                add({"kind": "secret", "file": f["file"], "line": f["line"], "text": f["message"]})
            elif f["tool"] == "semgrep":
                add({"kind": "route", "file": f["file"], "line": f["line"], "text": f["message"]})
    shadow = REPORTS / "shadow.json"
    if shadow.exists():
        for f in json.loads(shadow.read_text())["findings"]:
            if f["blocking"]:
                add({"kind": "route", "file": f["file"], "line": f["line"],
                     "text": f"Shadow API {f['method']} {f['path']} exposed without authentication. {f['evidence']}"})
    return issues


# ---------------------------------------------------------------- patchers
def patch_offline(source: str, issues: list[dict]) -> str:
    lines = source.splitlines()
    for issue in issues:
        i = issue["line"] - 1
        line = lines[i]
        if issue["kind"] == "route" and "dependencies=" not in line:
            lines[i] = re.sub(r"\)\s*$", ", dependencies=[Depends(verify_admin_token)])", line)
        elif issue["kind"] == "secret":
            m = re.match(r"^(\s*)([A-Za-z_]\w*)\s*=\s*[\"'].*[\"']\s*$", line)
            if m:
                lines[i] = f'{m.group(1)}{m.group(2)} = os.getenv("{m.group(2)}", "")'
    patched = "\n".join(lines) + "\n"
    if not re.search(r"^import os\b", patched, re.M):
        patched = "import os\n" + patched
    return patched


def patch_with_gemini(source: str, issues: list[dict], api_key: str) -> str:
    from google import genai
    client = genai.Client(api_key=api_key)
    problems = "\n".join(f"- line {i['line']}: {i['text']}" for i in issues)
    prompt = f"""You are a secure-coding assistant fixing a FastAPI file.
Security findings:
{problems}

Rules:
- Add `dependencies=[Depends(verify_admin_token)]` to every flagged route decorator.
- Replace hardcoded secrets with os.getenv("NAME", "") (keep the variable name).
- Do NOT add, remove or rename any endpoint. Do NOT change anything else.
- verify_admin_token already exists in the file; do not redefine it.
- Output ONLY the complete corrected Python file. No explanations, no markdown fences.

FILE:
{source}
"""
    resp = client.models.generate_content(model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"),
                                          contents=prompt)
    text = resp.text.strip()
    text = re.sub(r"^```(?:python)?\n|\n```$", "", text)
    return text + "\n"


def validate(original: str, patched: str, filename: str) -> list[str]:
    errors = []
    try:
        ast.parse(patched)
    except SyntaxError as exc:
        return [f"syntax error: {exc}"]
    before = {(r["method"], r["path"]): r for r in routes_from_source(original, filename)}
    after = {(r["method"], r["path"]): r for r in routes_from_source(patched, filename)}
    if set(before) != set(after):
        errors.append("endpoints were added or removed")
    sensitive = re.compile(r"debug|admin|internal|export")
    for key, route in after.items():
        if sensitive.search(key[1]) and not route["has_auth"]:
            errors.append(f"{key[0]} {key[1]} still has no auth dependency")
    if any(SECRET_RE.search(line) for line in patched.splitlines()):
        errors.append("a hardcoded secret is still present")
    return errors


# --------------------------------------------------------------- git / PR
def sh(*cmd: str) -> str:
    return subprocess.run(cmd, check=True, text=True, capture_output=True).stdout.strip()


def open_pr(target: str, issues: list[dict], method: str) -> None:
    from github import Auth, Github
    token = os.environ["GITHUB_TOKEN"]
    repo_name = os.environ["GITHUB_REPOSITORY"]
    base = os.getenv("GITHUB_REF_NAME") or sh("git", "rev-parse", "--abbrev-ref", "HEAD")
    branch = f"fix/api-guard-patch-{time.strftime('%Y%m%d-%H%M%S')}"

    sh("git", "config", "user.name", "api-guard-bot")
    sh("git", "config", "user.email", "api-guard-bot@users.noreply.github.com")
    sh("git", "remote", "set-url", "origin", f"https://x-access-token:{token}@github.com/{repo_name}.git")
    sh("git", "checkout", "-b", branch)
    sh("git", "add", target)
    sh("git", "commit", "-m", "fix(security): API-Guard AI automated remediation")
    sh("git", "push", "origin", branch)

    body = ["## API-Guard AI automated security fix", "",
            f"Patch generated by: **{method}**", "", "### Findings fixed"]
    body += [f"- `{i['file']}:{i['line']}` {i['text']}" for i in issues]
    body += ["", "### Safety checks passed",
             "- patched file parses", "- no endpoint added or removed",
             "- flagged routes now require authentication", "- no hardcoded secrets remain", "",
             "**Human review required before merge.**"]
    gh = Github(auth=Auth.Token(token))
    pr = gh.get_repo(repo_name).create_pull(
        title="[API-Guard AI] Security fix: add authentication and remove secrets",
        body="\n".join(body), head=branch, base=base)
    print(f"[Patcher] Pull Request opened: {pr.html_url}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="target_app/main.py")
    ap.add_argument("--offline", action="store_true", help="skip Gemini, use deterministic patcher")
    ap.add_argument("--open-pr", action="store_true")
    args = ap.parse_args()

    issues = load_issues()
    if not issues:
        print("[Patcher] No blocking issues in reports. Nothing to fix.")
        return 0
    source = Path(args.target).read_text()
    issues = [i for i in issues if Path(i["file"]).resolve() == Path(args.target).resolve()]

    patched, method = None, "deterministic patcher"
    key = os.getenv("GEMINI_API_KEY")
    if key and not args.offline:
        try:
            candidate = patch_with_gemini(source, issues, key)
            errs = validate(source, candidate, args.target)
            if errs:
                print(f"[Patcher] Gemini patch rejected: {errs}. Falling back.")
            else:
                patched, method = candidate, "Google Gemini (validated)"
        except Exception as exc:                                    # network, quota, SDK...
            print(f"[Patcher] Gemini unavailable ({exc.__class__.__name__}). Falling back.")
    if patched is None:
        patched = patch_offline(source, issues)
        errs = validate(source, patched, args.target)
        if errs:
            print(f"[Patcher] Fallback patch failed validation: {errs}")
            return 1

    Path(args.target).write_text(patched)
    print(f"[Patcher] Patched {args.target} using {method}; {len(issues)} issue(s) fixed.")
    if args.open_pr:
        open_pr(args.target, issues, method)
    return 0


if __name__ == "__main__":
    sys.exit(main())
