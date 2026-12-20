"""Seed for tests/alert_links_browser.cjs: stored events an alert links to."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ID = "0cbe5f0a1b2c3d4e5f60718293a4b5c6"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/150.0.0.0 Electron/40.0.0 Safari/537.36 Mattermost/5.12.0")


def seed(data):
    now = datetime.now(timezone.utc)
    at = lambda minutes: (now - timedelta(minutes=minutes)).isoformat()
    base = {"v": 1, "host": "mm.example", "method": "POST", "action": "blocked", "status": 400, "engine": "coraza",
            "inspection_limit": "fields", "content_class": "structured", "content_type": "application/json",
            "field_limit": 1000, "limit_action": "blocked", "coverage": "partial", "partial": "fields", "user_agent": UA}
    rows = [
        {**base, "id": ID, "time": at(60), "path": "/api/v4/client_perf", "body_fields": 1800, "client_ip": "198.51.100.60"},
        {**base, "id": "1aae5f0a1b2c3d4e5f60718293a4b5c6", "time": at(30), "path": "/api/v4/uploads/abcdefghijklmnopqrstuvwxyz", "body_fields": 1650, "client_ip": "192.0.2.1"},
        {**base, "id": "2bbe5f0a1b2c3d4e5f60718293a4b5c6", "time": at(29), "path": "/api/v4/uploads/bcdefghijklmnopqrstuvwxyza", "body_fields": 1720, "client_ip": "192.0.2.2"},
        {**base, "id": "4dde5f0a1b2c3d4e5f60718293a4b5c6", "time": at(25), "path": "/api/v4/uploads/defghijklmnopqrstuvwxyzabc", "body_fields": 1580, "client_ip": "192.0.2.4"},
        {**base, "id": "3cce5f0a1b2c3d4e5f60718293a4b5c6", "time": at(20), "host": "other.example", "path": "/api/v4/uploads/cdefghijklmnopqrstuvwxyzab", "body_fields": 1960, "client_ip": "192.0.2.3"},
    ]
    Path(data, "events.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    Path(data, "config.json").write_text(json.dumps({"schema_version": 1, "mode": "block", "learning": {"days": 7, "activated_at": at(24 * 60)}}))
    return None
