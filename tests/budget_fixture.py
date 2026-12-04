"""Explicit synthetic daily-export-shaped evidence, never live traffic."""
import json
from pathlib import Path
from datetime import datetime, timezone


def seed(data):
    root = Path(data)
    now = datetime.now(timezone.utc)
    stamp = now.isoformat()
    host = "reports.example"
    path = "/api/ingest/customer-a/datensatz"
    cfg = json.loads((root / "config.json").read_text())
    cfg["body_timeout_ms"] = 2500
    (root / "config.json").write_text(json.dumps(cfg))
    base = dict(v=1, time=stamp, host=host, method="POST", path=path,
                client_ip="192.0.2.42", action="oversize", coverage="partial",
                partial="fields", inspection_limit="fields", limit_action="allowed_partial",
                content_class="structured", body_limit_bytes=65536, field_limit=1000,
                url_field_limit=1000, wait_ms=0, inspect_ms=340, timeout_ms=2500)
    rows = [{**base, "id": "budget-"+str(n), "body_fields": n, "observed_body_bytes": 14000}
            for n in [1027, 1387, 1411, 1375, 1303]]
    rows.append({**base, "id": "budget-split", "path": "/api/ingest/customer-a/oversized", "body_fields": 6395,
                 "observed_body_bytes": 65536, "body_cut": True, "counts_incomplete": True})
    with (root / "events.jsonl.1").open("a") as f:
        f.write("".join(json.dumps(row)+"\n" for row in rows))
    hour = int(now.timestamp()) // 3600 * 3600
    (root / "history.json").write_text(json.dumps({"version": 1, "field_costs": [0.34]*5,
        "hours": [{"t": hour, "oversize": 6, "partial": 6, "partial_hosts": {host: {"fields": 6}}}]}))
    learning = json.loads((root / "learning.json").read_text())
    learning[host] = {"since": stamp, "requests": 6, "findings": {}}
    (root / "learning.json").write_text(json.dumps(learning))
