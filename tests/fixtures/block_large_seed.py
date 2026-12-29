"""Protection on, large uploads refused: for tests/large_todo_browser.cjs."""
import json
from pathlib import Path


def seed(data):
    Path(data, "config.json").write_text(json.dumps({"schema_version": 1, "mode": "block", "structured_oversize": "reject", "upload_oversize": "reject", "hosts": {"api.example": {"mode": "block", "max_body_kb": 48}}}))
