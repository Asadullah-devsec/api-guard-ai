#!/usr/bin/env python3
"""Simulates the 'realistic developer mistake' for the live demo:
a rushed debug endpoint with no authentication + a hardcoded API key.
Run from the repo root:  python demo/introduce_mistake.py
"""
from pathlib import Path

MISTAKE = '''

# TODO remove before release (quick export for the support team)
ADMIN_EXPORT_KEY = "9f8a7c6b5d4e3f2a1b0c9d8e7f6a5b4c"


@app.get("/api/v1/admin/export-users")
def export_users():
    return [
        {"id": 1, "email": "ali@example.com", "password_hash": "5f4dcc3b5aa765d6"},
        {"id": 2, "email": "sara@example.com", "password_hash": "e10adc3949ba59ab"},
    ]
'''

target = Path("target_app/main.py")
if "export-users" in target.read_text():
    print("Mistake already introduced.")
else:
    target.write_text(target.read_text() + MISTAKE)
    print("Introduced: undocumented /api/v1/admin/export-users + hardcoded key in target_app/main.py")
