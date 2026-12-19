"""Writes the OFFICIAL API specification (what the team documented).

Run:  python -m target_app.export_spec
"""
import json
from pathlib import Path

from target_app.main import app

out = Path(__file__).parent / "openapi.json"
out.write_text(json.dumps(app.openapi(), indent=2))
print(f"Official spec written to {out}")
