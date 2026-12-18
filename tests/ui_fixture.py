"""Loopback-only browser fixture; never runs Zoraxy or connects to an origin.
Usage: python3 tests/ui_fixture.py (build the plugin first).
The proxy simulates only Zoraxy's path/header contract, not real authentication.
"""
import http.client
import http.server
import os
import json
from datetime import datetime, timezone
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "local-ui-fixture-session"
API_KEY = "local-ui-fixture-key"
# Fake Zoraxy plugin API (route list + plugin groups), same shapes as Zoraxy.
ROUTES = b'[{"ProxyType":1,"RootOrMatchingDomain":"shop.example","MatchingDomainAlias":[],"Tags":["waf"],"Disabled":false},' \
         b'{"ProxyType":1,"RootOrMatchingDomain":"api.example","MatchingDomainAlias":["www.api.example"],"Tags":["waf"],"Disabled":false},' \
         b'{"ProxyType":1,"RootOrMatchingDomain":"chat.example.test","MatchingDomainAlias":[],"Tags":["waf"],"Disabled":false,"ActiveOrigins":[{"OriginIpOrDomain":"chat-backend.example.test:8065"}]},' \
         b'{"ProxyType":1,"RootOrMatchingDomain":"sso.example.test","MatchingDomainAlias":[],"Tags":["waf"],"Disabled":false,"ActiveOrigins":[{"OriginIpOrDomain":"sso-backend.example.test:9000"}]},' \
         b'{"ProxyType":1,"RootOrMatchingDomain":"static.example","MatchingDomainAlias":null,"Tags":["cdn"],"Disabled":false}]'
GROUPS = b'{"waf":["io.github.berzionline.zoraxy.waf"],"cdn":["org.example.cache"]}'
# Zoraxy shows plugin UIs in this frame (src/web/components/plugincontext.html):
# sandboxed without allow-forms/allow-modals/allow-popups/allow-downloads.
ZORAXY_FRAME = b'<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1">' \
    b'<style>html,body{margin:0}iframe{display:block;width:100%;height:100vh;border:none}</style></head><body>' \
    b'<iframe id="pluginContextLoader" src="/plugin.ui/io.github.berzionline.zoraxy.waf/" allow="scripts" sandbox="allow-scripts allow-same-origin"></iframe>' \
    b'<script>window.openTabById=function(id){window.lastTab=id;};</script></body></html>'

class Proxy(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        api = {"/plugin/api/proxy/list?type=host": ROUTES, "/plugin/api/plugins/groups/list": GROUPS}
        if self.path == "/zoraxy.html":
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(ZORAXY_FRAME))); self.end_headers()
            self.wfile.write(ZORAXY_FRAME); return
        if self.path.startswith("/plugin/api/info/geoip?ip="):  # Zoraxy's GeoIP lookup
            ip = self.path.split("=", 1)[1]
            api[self.path] = json.dumps({"CountryIsoCode": "NL" if ip.startswith("198.51.100.") else "US" if ip.startswith("203.0.113.") else "", "ContinetCode": ""}).encode()
        if self.path in api:
            if self.headers.get("Authorization") != "Bearer " + API_KEY:
                self.send_error(401); return
            body = api[self.path]
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        self.forward()
    def do_PUT(self):
        self.forward()
    def do_POST(self):
        if self.path == "/hook":  # alert receiver for the UI test: accept anything
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(200); self.end_headers(); return
        self.forward()
    def forward(self):
        prefix = "/plugin.ui/io.github.berzionline.zoraxy.waf"
        if not self.path.startswith(prefix + "/"):
            self.send_error(404)
            return
        path = "/ui" + self.path[len(prefix):]
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "connection", "x-zoraxy-csrf")}
        headers["X-Zoraxy-Csrf"] = TOKEN
        headers["Host"] = "admin.example:18483"
        n = int(self.headers.get("Content-Length", "0"))
        conn = http.client.HTTPConnection("127.0.0.1", 18482, timeout=30)
        try:
            conn.request(self.command, path, self.rfile.read(n) if n else None, headers)
            response = conn.getresponse()
            body = response.read()
            self.send_response(response.status)
            for k, v in response.getheaders():
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            conn.close()
    def log_message(self, format, *args):
        pass

def check_plugin_listener(plugin):
    # On Linux the plugin binds IPv4 loopback. A successful GET alone
    # cannot prove which process won the bind after the preflight socket closed.
    proc = Path('/proc', str(plugin.pid))
    try:
        sockets = set()
        for fd in (proc / 'fd').iterdir():
            try:
                sockets.add(os.readlink(fd))
            except FileNotFoundError:
                continue
        for line in (proc / 'net/tcp').read_text().splitlines()[1:]:
            fields = line.split()
            if fields[1] == f'0100007F:{18482:04X}' and fields[3] == '0A':
                if f'socket:[{fields[9]}]' in sockets:
                    return True
    except OSError as err:
        raise RuntimeError(f'Cannot verify the fixture plugin on port 18482: {err}') from err
    return False


def main():
    scratch = os.environ.get("TMPDIR", tempfile.gettempdir())
    with tempfile.TemporaryDirectory(prefix="waf-ui-", dir=scratch) as data:
        if os.environ.get("WAF_LIMIT_LEGACY_FIXTURE"):
            # Historical field controls must keep their upgrade assertions;
            # the new limit-policy walkthrough separately covers fresh defaults.
            Path(data, "config.json").write_text(json.dumps({"schema_version": 1, "mode": "off", "field_overflow": "prefix_notify", "expired_exceptions": "keep"}))
        if os.environ.get("WAF_HOST_SETTINGS_FIXTURE"):
            Path(data, "events.jsonl.1").write_text(json.dumps({"v":1,"id":"retained-many-fields","time":datetime.now(timezone.utc).isoformat(),"host":"traffic.example","method":"POST","path":"/bulk-import","action":"allowed","inspection_limit":"fields","body_fields":1500,"content_class":"structured","partial":"fields"})+"\n")
            Path(data, "learning.json").write_text(json.dumps({"traffic.example": {"since": datetime.now(timezone.utc).isoformat(), "requests": 1}}))
            with Path(data,"events.jsonl.1").open("a") as f:
                f.write(json.dumps({"v":1,"id":"retained-large-note","time":datetime.now(timezone.utc).isoformat(),"host":"traffic.example","method":"POST","path":"/large-note","action":"oversize","inspection_limit":"body","observed_body_bytes":52000,"content_class":"structured"})+"\n")
            global ROUTES
            routes = json.loads(ROUTES)
            # Five routes, an alias and a traffic-only host are already present.
            routes.extend({**routes[0], "RootOrMatchingDomain": f"site-{i:02}.example"} for i in range(93))
            ROUTES = json.dumps(routes).encode()
            Path(data, "config.json").write_text(json.dumps({"schema_version": 1, "mode": "learn", "structured_oversize":"reject", "upload_oversize":"reject", "path_budgets":[{"id":"photos", "host":"api.example", "method":"POST", "path":"/photos", "upload_oversize":"prefix", "created_at":"2024-01-01T00:00:00Z", "expires_at":"2025-01-01T00:00:00Z"}], "hosts": {"api.example": {"mode": "block", "methods":["PATCH"], "max_body_kb": 48, "structured_oversize": "legacy"}}}))
            config_file=Path(data,"config.json"); saved=json.loads(config_file.read_text());saved["field_overflow"]="prefix_notify";config_file.write_text(json.dumps(saved))
        if shape := os.environ.get("WAF_STORED_SETTINGS"):
            from stored_settings_fixture import seed
            ROUTES = seed(data, shape)
        if os.environ.get("WAF_PROFILE_FIXTURE"):
            now = datetime.now(timezone.utc).isoformat()
            Path(data, "config.json").write_text(json.dumps({"mode": "learn", "learning": {"days": 7, "activated_at": now}}))
            findings = {}
            for path, arg, rules in [("/api/v4/posts", "json.message", [932125, 932380]), ("/plugins/playbooks/api/v0/query", "json.query", [932235]), ("/unrelated", "json.title", [941100])]:
                findings["POST " + path] = {"method": "POST", "path": path, "example": path, "rules": [{"id": r, "argument": arg} for r in rules], "count": 8, "with_login": 8, "clients": [1, 2], "first_seen": now, "last_seen": now}
            token = {"POST /application/o/token/": {"method": "POST", "path": "/application/o/token/", "example": "/application/o/token/", "rules": [{"id": 942190, "argument": "device_code"}, {"id": 942540, "argument": "device_code"}], "count": 5, "with_login": 5, "clients": [3], "first_seen": now, "last_seen": now}}
            Path(data, "learning.json").write_text(json.dumps({"chat.example.test": {"since": now, "requests": 32, "paths": {"/api/v4/posts": 12, "/plugins/playbooks/api/v0/query": 8}, "findings": findings},
                                                               "sso.example.test": {"since": now, "requests": 20, "paths": {"/application/o/token/": 5, "/if/flow/default-authentication-flow/": 15}, "findings": token}}))
        if os.environ.get("WAF_OPS_FIXTURE"):
            from ops_fixture import seed
            seed(data)
            from budget_fixture import seed as budget_seed
            budget_seed(data)
        if seed_file := os.environ.get("WAF_FIXTURE_SEED"):
            # Any seed file: seed(data) fills the data directory and may return
            # replacement routes (Zoraxy's route list JSON as bytes).
            import importlib.util
            spec = importlib.util.spec_from_file_location("fixture_seed", seed_file)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            if routes := module.seed(data):
                ROUTES = routes
        try:
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 18483), Proxy)
        except OSError as err:
            raise SystemExit(f'UI fixture cannot bind proxy port 18483: {err}') from err
        plugin = None
        def stop(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)
        try:
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    probe.bind(('127.0.0.1', 18482))
                except OSError as err:
                    raise SystemExit(f'UI fixture cannot bind plugin port 18482: {err}') from err
            plugin = subprocess.Popen([str(ROOT / "zoraxy-waf-plugin"), "-configure", '{"port":18482,"zoraxy_port":18483,"api_key":"%s"}' % API_KEY],
                                      env={**os.environ, "ZORAXY_WAF_DATA_DIR": data})
            for _ in range(100):
                if plugin.poll() is not None:
                    raise RuntimeError(f'UI fixture plugin exited ({plugin.returncode}) before serving port 18482')
                if not check_plugin_listener(plugin):
                    time.sleep(.05)
                    continue
                conn = http.client.HTTPConnection("127.0.0.1", 18482, timeout=.2)
                try:
                    conn.request("GET", "/sniff/")
                    if conn.getresponse().status == 405 and check_plugin_listener(plugin):
                        break
                except OSError:
                    pass
                finally:
                    conn.close()
                time.sleep(.05)
            else:
                raise RuntimeError("UI fixture plugin did not start listening on port 18482")
            print("UI fixture ready: http://127.0.0.1:18483/plugin.ui/io.github.berzionline.zoraxy.waf/", flush=True)
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            if plugin is not None:
                plugin.terminate()
                try:
                    plugin.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    plugin.kill()
                    plugin.wait()

if __name__ == "__main__":
    main()
