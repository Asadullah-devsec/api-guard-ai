#!/usr/bin/env python3
"""Runs Gitleaks (secrets) + Semgrep (insecure code) and merges the results
into one unified JSON file: reports/scan.json. Exit code 1 if anything is found.

If a tool is not installed, a small built-in regex scanner covers secrets so the
demo still works (the report says which tools actually ran).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SECRET_RE = re.compile(
    r"""(?ix)^\s*[A-Za-z_]*(api[_-]?key|secret|token|passwd|password)[A-Za-z_]*\s*=\s*["'][A-Za-z0-9_\-/+=]{16,}["']"""
)


def run_gitleaks(target: str):
    if not shutil.which("gitleaks"):
        return None
    out = Path(tempfile.mkdtemp()) / "gitleaks.json"
    subprocess.run(
        ["gitleaks", "detect", "--source", target, "--no-git", "--redact",
         "--report-format", "json", "--report-path", str(out), "--exit-code", "0"],
        capture_output=True, text=True)
    try:
        data = json.loads(out.read_text() or "[]") or []
    except (FileNotFoundError, ValueError):
        data = []
    return [{
        "tool": "gitleaks", "rule": d.get("RuleID"), "severity": "HIGH",
        "file": d.get("File"), "line": d.get("StartLine"),
        "message": f"Hardcoded secret detected ({d.get('Description', 'secret')}). Value redacted.",
    } for d in data]


def run_semgrep(target: str, rules: str):
    if not shutil.which("semgrep"):
        return None
    proc = subprocess.run(
        ["semgrep", "--config", rules, "--json", "--quiet", "--metrics=off",
         "--disable-version-check", target],
        capture_output=True, text=True)
    try:
        data = json.loads(proc.stdout).get("results", [])
    except ValueError:
        return None
    return [{
        "tool": "semgrep", "rule": d["check_id"].split(".")[-1],
        "severity": d["extra"].get("severity", "ERROR"),
        "file": d["path"], "line": d["start"]["line"],
        "message": " ".join(d["extra"]["message"].split()),
    } for d in data]


def builtin_secret_scan(target: str):
    findings = []
    for py in Path(target).rglob("*.py"):
        for n, line in enumerate(py.read_text().splitlines(), 1):
            if SECRET_RE.search(line):
                findings.append({
                    "tool": "builtin-regex", "rule": "hardcoded-secret", "severity": "HIGH",
                    "file": str(py), "line": n,
                    "message": "Hardcoded secret-looking value assigned in source. Value redacted.",
                })
    return findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="target_app")
    ap.add_argument("--rules", default="semgrep/rules.yml")
    ap.add_argument("--report", default="reports/scan.json")
    args = ap.parse_args()

    tools, findings = {}, []
    g = run_gitleaks(args.target)
    if g is None:
        tools["gitleaks"] = "not installed -> built-in regex fallback used"
        g = builtin_secret_scan(args.target)
    else:
        tools["gitleaks"] = "ran"
    findings += g

    s = run_semgrep(args.target, args.rules)
    tools["semgrep"] = "ran" if s is not None else "not installed or failed"
    findings += s or []

    # normalise paths (gitleaks may report relative to --source)
    for f in findings:
        if f["file"] and not Path(f["file"]).exists():
            alt = Path(args.target) / f["file"]
            if alt.exists():
                f["file"] = str(alt)

    report = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "tools": tools,
              "summary": {"findings": len(findings)}, "findings": findings}
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(json.dumps(report, indent=2))

    print(f"[Scanners] tools: {tools}")
    for f in findings:
        print(f"  [{f['severity']}] {f['tool']}:{f['rule']}  {f['file']}:{f['line']}  {f['message']}")
    if not findings:
        print("  Clean: no secrets or insecure routes found.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
