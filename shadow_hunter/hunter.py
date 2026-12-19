#!/usr/bin/env python3
"""Shadow API Hunter.

1. Reads every .py file with Python's `ast` module and extracts the routes
   that are really defined in code (e.g. @app.get("/path")).
2. Loads the OFFICIAL spec (openapi.json) and subtracts: code - spec = shadow APIs.
3. Sends an UNAUTHENTICATED request to each shadow route (safe methods only)
   to prove whether data is really exposed.
4. Writes reports/shadow.json and exits 1 if anything is blocking.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
SAFE_METHODS = {"GET", "HEAD"}          # we never send state-changing requests
AUTH_HINTS = ("verify", "auth", "token", "admin", "current_user", "security", "permission")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


# --------------------------------------------------------------------------
# Step 1: static route extraction (AST)
# --------------------------------------------------------------------------
def _is_auth_dependency(call: ast.Call) -> bool:
    return any(hint in ast.unparse(call).lower() for hint in AUTH_HINTS)


def _has_auth(func: ast.AST, decorator: ast.AST) -> bool:
    """Heuristic: is there a Depends(<auth-looking function>) on this route?"""
    roots = [decorator] + [d for d in func.args.defaults + func.args.kw_defaults if d is not None]
    for root in roots:
        for node in ast.walk(root):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "Depends" and _is_auth_dependency(node)):
                return True
    return False


def routes_from_source(text: str, filename: str = "<string>") -> list[dict]:
    routes = []
    tree = ast.parse(text, filename=filename)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr in HTTP_METHODS and dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)):
                routes.append({
                    "method": dec.func.attr.upper(),
                    "path": dec.args[0].value,
                    "file": filename,
                    "line": dec.lineno,
                    "function": node.name,
                    "has_auth": _has_auth(node, dec),
                })
    return routes


def extract_routes(source_dir: str) -> list[dict]:
    routes = []
    for py in sorted(Path(source_dir).rglob("*.py")):
        try:
            routes += routes_from_source(py.read_text(), str(py))
        except SyntaxError as exc:
            print(f"[warn] could not parse {py}: {exc}", file=sys.stderr)
    return routes


# --------------------------------------------------------------------------
# Step 2: specification diff
# --------------------------------------------------------------------------
def load_spec_operations(spec_path: str) -> set[tuple[str, str]]:
    spec = json.loads(Path(spec_path).read_text())
    ops = set()
    for path, item in spec.get("paths", {}).items():
        for method in item:
            if method.lower() in HTTP_METHODS:
                ops.add((method.upper(), path))
    return ops


# --------------------------------------------------------------------------
# Step 3: live probe (DAST)
# --------------------------------------------------------------------------
def probe(base_url: str, method: str, path: str) -> dict:
    url = base_url.rstrip("/") + re.sub(r"\{[^}]+\}", "1", path)
    if method not in SAFE_METHODS:
        return {"status": None, "exposed": None, "note": f"{method} not probed (could change data)"}
    try:
        resp = requests.request(method, url, timeout=5, allow_redirects=False)
    except requests.RequestException as exc:
        return {"status": None, "exposed": None, "note": f"probe failed: {exc.__class__.__name__}"}

    result = {"status": resp.status_code, "exposed": None, "note": ""}
    if 200 <= resp.status_code < 300:
        result["exposed"] = True
        try:
            data = resp.json()
            if isinstance(data, list):
                fields = sorted(data[0].keys()) if data and isinstance(data[0], dict) else []
                result["note"] = f"returned {len(data)} records, fields: {fields}"
            elif isinstance(data, dict):
                result["note"] = f"returned object, fields: {sorted(data.keys())}"
        except ValueError:
            result["note"] = f"returned {len(resp.content)} bytes"
    elif resp.status_code in (401, 403):
        result["exposed"] = False
        result["note"] = "endpoint rejected the unauthenticated request"
    return result


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="API-Guard Shadow API Hunter")
    ap.add_argument("--source", default="target_app")
    ap.add_argument("--spec", default="target_app/openapi.json")
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--report", default="reports/shadow.json")
    ap.add_argument("--allow-remote", action="store_true",
                    help="allow probing hosts other than localhost (only with permission!)")
    args = ap.parse_args()

    host = urlparse(args.base_url).hostname
    if host not in LOCAL_HOSTS and not args.allow_remote:
        print(f"Refusing to probe non-local host '{host}'. Use --allow-remote only on systems you own.")
        return 2

    routes = extract_routes(args.source)
    spec_ops = load_spec_operations(args.spec)
    shadow = [r for r in routes if (r["method"], r["path"]) not in spec_ops]

    findings = []
    for r in shadow:
        p = probe(args.base_url, r["method"], r["path"])
        # blocking = proven exposure, or unknown + no auth visible in code
        blocking = p["exposed"] is True or (p["exposed"] is None and not r["has_auth"])
        findings.append({
            "type": "shadow_api",
            "method": r["method"], "path": r["path"],
            "file": r["file"], "line": r["line"],
            "has_auth_in_code": r["has_auth"],
            "probe_status": p["status"], "exposed": p["exposed"], "evidence": p["note"],
            "blocking": blocking,
            "severity": "HIGH" if blocking else "LOW",
            "owasp": "API9:2023 Improper Inventory Management"
                     + (" + API2:2023 Broken Authentication" if blocking else ""),
        })

    report = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {"routes_in_code": len(routes), "routes_in_spec": len(spec_ops),
                    "shadow_apis": len(findings),
                    "blocking": sum(f["blocking"] for f in findings)},
        "findings": findings,
    }
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(json.dumps(report, indent=2))

    print(f"[Shadow Hunter] routes in code: {len(routes)} | in official spec: {len(spec_ops)} "
          f"| shadow: {len(findings)}")
    for f in findings:
        tag = "BLOCK" if f["blocking"] else "warn "
        print(f"  [{tag}] {f['method']} {f['path']}  ({f['file']}:{f['line']})  "
              f"probe={f['probe_status']}  {f['evidence']}")
    if not findings:
        print("  No shadow APIs. Code and spec agree.")
    return 1 if report["summary"]["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
