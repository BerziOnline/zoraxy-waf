"""Synthetic retained events and findings for the operations browser tests."""
import json
from pathlib import Path
from datetime import datetime, timezone


# The current catalogue version: app wording needs the applied version to match.
def pv(profile_id):
    return json.loads(Path(__file__).resolve().parents[1].joinpath('profiles', profile_id + '.json').read_text())['version']


def seed(data):
    now = datetime.now(timezone.utc).isoformat()
    Path(data, "config.json").write_text(json.dumps({"schema_version": 1, "mode": "block", "field_overflow": "prefix_notify", "learning": {"days": 7, "activated_at": now}}))
    findings = {}
    for path in ("/api/items/*/token", "/no-longer-stored/*/token"):
        findings["POST " + path] = {"method": "POST", "path": path, "example": path.replace("*", "123456"), "rules": [{"id": 920420}], "count": 10, "with_login": 10, "clients": [1], "first_seen": now, "last_seen": "2026-11-04T10:00:00Z"}
    findings['limit:body:POST /upload/{id}'] = {"limit_kind": "body", "method": "POST", "path": "/upload/{id}", "example": "/upload/123", "rules": [{"id": 0}], "count": 1, "max_body_bytes": 100000, "content_class": "structured", "first_seen": now, "last_seen": now}
    findings['POST /no-longer-stored/*/token']['last_seen']='2026-10-30T10:00:00Z'
    learning = {"shop.example": {"since": now, "requests": 20, "findings": findings}}
    # Typical finding shapes of these apps (invented example times); the event
    # details below are synthetic test inputs.
    for f in json.loads(Path(__file__).with_name('app_findings.json').read_text())['findings']:
        f = {**f, 'first_seen': '2026-11-01T00:00:00Z', 'clients': [1, 2], 'example': f['path'].replace('*', '123456'), 'local': f.get('local') or 0}
        host = f.pop('host')
        learning.setdefault(host, {'since': now, 'requests': 200, 'findings': {}})['findings'][f['method']+' '+f['path']] = f
    for host, rules, login, local in [('attack.example', [942100,932235],0,0),('names.example',[930120],5,5),('fake-cookie.example',[942100],2,0),('proxy.example',[942100],2,2)]:
        count=2 if host in ['fake-cookie.example','proxy.example'] else 5
        f = {'method':'POST','path':'/search','example':'/search','rules':[{'id':r,'argument':'q' if host in ['fake-cookie.example','proxy.example'] else 'json.message'} for r in rules], 'count':count,'with_login':login,'local':local,'clients':[1] if host=='proxy.example' else [1,2],'first_seen':'2026-11-16T12:00:00Z','last_seen':'2026-11-18T12:00:00Z'}
        learning[host]={'since':now,'requests':count,'findings':{'POST /search':f}}
    auth=learning['authentik.home.example']['findings']['GET /if/flow/*/'];auth['first_seen']='2026-11-16T12:00:00Z';auth['last_seen']='2026-11-18T12:00:00Z'
    # Two local and two external clients, as in the retained requests below.
    learning['mm.home.example']['findings']['POST /api/v4/posts']['clients']=[1,2,3,4]
    many={'method':'POST','path':'/many','example':'/many','rules':[{'id':942100,'argument':'q'}],'count':225,'with_login':225,'local':225,'clients':[1,2],'first_seen':'2026-11-16T12:00:00Z','last_seen':'2026-11-18T12:00:00Z'}
    learning['many.example']={'since':now,'requests':225,'findings':{'POST /many':many}}
    # Synthetic counter includes two additional non-finding login requests.
    learning['immich.home.example']['paths']={'/api/activities':42}
    for record in learning.values():
        for finding in record['findings'].values():
            finding['verified_local'] = finding.get('local', 0)
    Path(data, "learning.json").write_text(json.dumps(learning))
    cfg=json.loads(Path(data,'config.json').read_text());cfg['hosts']={'authentik.home.example':{'mode':'inherit','profiles':[{'id':'authentik','version':pv('authentik')}]},'mm.home.example':{'mode':'learn','profiles':[{'id':'mattermost','version':pv('mattermost')}]},'report.example':{'mode':'report'}};Path(data,'config.json').write_text(json.dumps(cfg))
    rows = []
    for i, method, path, rule in [(1, "POST", "/api/items/123456/token", 920420), (2, "GET", "/api/items/123456/token", 920420), (3, "POST", "/api/items/123456/token", 942100), (4, "POST", "/api/items//token", 920420)]:
        rows.append({"v": 1, "id": str(i), "time": now, "host": "shop.example", "method": method, "path": path, "client_ip": "192.0.2.10", "action": "blocked", "coverage": "full", "matches": [{"rule_id": rule, "message": "Synthetic fixture rule"}]})
    rows.append({"v": 1, "id": "busy", "time": now, "host": "shop.example", "method": "GET", "path": "/static/busy.js", "client_ip": "192.0.2.10", "action": "error", "coverage": "unknown", "inspection_limit": "time", "limit_action": "fail_open", "wait_ms": 2000, "inspect_ms": 500, "timeout_ms": 2500})
    rows.append({"v": 1, "id": "body-limit", "time": now, "host": "shop.example", "method": "POST", "path": "/upload/123", "action": "blocked", "coverage": "partial", "inspection_limit": "body", "limit_action": "blocked", "observed_body_bytes": 100000})
    rows.append({"v": 1, "id": "capacity", "time": now, "host": "shop.example", "method": "GET", "path": "/static/capacity.js", "client_ip": "192.0.2.10", "action": "error", "coverage": "unknown", "inspection_limit": "capacity", "limit_action": "fail_open", "wait_ms": 0, "inspect_ms": 0, "timeout_ms": 2500})
    rows.append({"v": 1, "id": "closed", "time": now, "host": "shop.example", "method": "GET", "path": "/static/closed.js", "client_ip": "192.0.2.10", "action": "error", "coverage": "unknown", "inspection_limit": "time", "limit_action": "fail_closed", "status": 503, "wait_ms": 2000, "inspect_ms": 500, "timeout_ms": 2500})
    for row in rows:
        if row['action'] == 'error':
            row['status'] = 503
    rows.append({"v": 1, "id": "plain", "time": now, "host": "shop.example", "method": "GET", "path": "/static/plain.js", "action": "error", "coverage": "unknown", "status": 503, "limit_action": "fail_open", "error": "Engine inspection failed"})
    rows.append({"v": 1, "id": "old", "time": now, "host": "shop.example", "method": "GET", "path": "/static/old.js", "action": "error", "coverage": "unknown", "status": 503, "inspection_limit": "time", "error": "Engine inspection failed"})
    for host in ['authentik.home.example','immich.home.example','mm.home.example','attack.example','names.example','fake-cookie.example','proxy.example','many.example']:
        for key,f in learning[host]['findings'].items():
            if host=='mm.home.example' and f['path']!='/api/v4/posts':continue
            if host=='immich.home.example' and f['path']!='/api/activities':continue
            if host=='authentik.home.example' and f['path']!='/if/flow/*/':continue
            for i in range(f['count']):
                ip='10.0.0.'+str(2+i%2) if i<(f.get('local') or 0) else '198.51.100.'+str(2+i%2)
                if host=='proxy.example':ip='10.0.0.2'
                when=f['first_seen'] if i==0 else f['last_seen']
                if host=='immich.home.example':when=f'2026-11-0{1+i%4}T12:00:00Z'
                matches=[{'rule_id':r['id'],'targets':['REQUEST_HEADERS:Content-Type' if not r.get('argument') else ('ARGS_NAMES:' if host=='names.example' else 'ARGS:')+r['argument']]} for r in f['rules']]
                rows.append({'v':1,'id':host+key+str(i),'time':when,'host':host,'method':f['method'],'path':f['example'],'client_ip':ip,'client_ip_checked':True,'user_agent':('client-'+str(i)+'\n'+'x'*180) if host=='names.example' else 'synthetic app','content_type':('text/x-'+str(i)) if host=='names.example' else 'application/json','header_names':['Cookie'] if i<f['with_login'] else [],'action':'would_block','mode':'learn','coverage':'full','anomaly_score':25 if host=='attack.example' else 5,'matches':matches})
    rows.append({'v':1,'id':'logged-upload','time':now,'host':'shop.example','method':'POST','path':'/logged-upload','action':'oversize','coverage':'partial','partial':'upload','inspection_limit':'body','limit_action':'allowed_partial','severity':'log','upload_confirmed':True,'content_class':'upload'})
    # Same host/path/rules outside the finding window must not enter its drill-down.
    auth_row = next(r for r in rows if r['host']=='authentik.home.example')
    for label, when in [('before','2026-11-15T12:00:00Z'),('after','2026-11-19T12:00:00Z')]:
        rows.append({**auth_row,'id':'outside-'+label+'-auth','time':when})
    for row in rows:
        if row.get('client_ip_checked'):
            row['client_ip_verified'] = True  # fixture clients are direct peers
    Path(data, "events.jsonl.1").write_text("".join(json.dumps(r) + "\n" for r in rows))
