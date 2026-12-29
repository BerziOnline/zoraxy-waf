"""Protection on; one host lets large app data pass with its start checked: for tests/json_limit_browser.cjs."""
import json
from pathlib import Path


def seed(data):
    Path(data, "config.json").write_text(json.dumps({"schema_version": 1, "mode": "block", "fail_closed": False, "structured_oversize": "reject", "upload_oversize": "reject", "hosts": {"api.example": {"mode": "block", "max_body_kb": 48, "structured_oversize": "prefix"}}}))
