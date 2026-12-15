"""Synthetic installations; no origin or customer data."""
import json
from pathlib import Path


def seed(directory, shape):
    if shape in ('quiet','config-error','update'):
        quiet: dict[str, object] = dict(mode='block', structured_oversize='reject', upload_oversize='reject', field_overflow='block_notify', url_field_overflow='block')
        if shape == 'update':
            # Mattermost applied at an older profile version than the bundled catalogue offers, with the
            # lines that version saved: every current entry except the newest one.
            profile = json.loads(Path(__file__).resolve().parent.parent.joinpath('profiles', 'mattermost.json').read_text())
            older = [e for e in profile['exceptions'] if e.get('protocol') != 'body-form']
            assert len(older) == len(profile['exceptions']) - 1
            lines = []
            for n, e in enumerate(older):
                secret = e.get('target_class') == 'secret'
                for rule in ([0] if secret else e['rules']):
                    path = e['path']
                    lines.append(dict(id=f'mm4-{n}-{rule}', host='quiet.example', method=e['method'], path=path,
                                      argument=e.get('argument', ''), rule_id=rule, all_rules=secret,
                                      reason=f"Mattermost v4: {e['reason']}", source='profile:mattermost@4',
                                      created_at='2026-11-01T00:00:00Z', expires_at='2027-11-01T00:00:00Z',
                                      **({'path_syntax': 2} if '*' in path.rstrip('*') else {})))
            quiet['exceptions'] = lines
            quiet['hosts'] = {'quiet.example': {'mode': 'inherit', 'methods': ['PUT', 'PATCH', 'DELETE'],
                                                'profiles': [{'id': 'mattermost', 'version': 4,
                                                              'exception_ids': [x['id'] for x in lines]}]}}
        Path(directory, 'config.json').write_text(json.dumps(quiet))
        if shape == 'config-error':
            Path(directory, 'config.json').write_text('{')
        return json.dumps([dict(ProxyType=1, RootOrMatchingDomain='quiet.example', MatchingDomainAlias=[], Tags=['waf'], Disabled=False)]).encode()
    keep_due = shape == 'keep-due'
    review = shape == 'review'
    if review or keep_due:
        shape = 'retained'
    n, count = {'retained': (3, 92), 'many': (100, 300)}[shape]
    hosts = [f'site-{i:03}.example' for i in range(n)]
    exceptions = [dict(id=f'form-{i}', host=hosts[i % n], method='POST',
                       path=f'/forms/{i}', argument='json.note', rule_id=933210,
                       reason='Application note field', created_at='2025-01-01T00:00:00Z',
                       expires_at='2028-01-01T00:00:00Z', path_syntax=2,
                       **({'source': 'profile:example-forms@1'} if i % 4 == 0 else {}))
                  for i in range(count)]
    overrides: dict[str, dict] = {hosts[0]: {'mode':'inherit','max_body_kb':48,'upload_oversize':'legacy'}}
    if shape == 'retained':
        for i in [1, 2]:
            exceptions[i]['expires_at'] = '2025-12-01T00:00:00Z'
        exceptions[1]['exact_host'] = True
        overrides[hosts[1]] = {'mode':'inherit','upload_oversize':'reject'}
    cfg = dict(schema_version=1, mode='block', structured_oversize='legacy',
               upload_oversize='legacy', field_overflow='prefix_notify', url_field_overflow='prefix',
               expired_exceptions='keep' if keep_due else 'disable', reject_oversize=False,
               hosts=overrides, exceptions=exceptions)
    if shape == 'retained':
        base = dict(host=hosts[0], method='POST', created_at='2024-01-01T00:00:00Z')
        cfg['path_budgets'] = [dict(base, id='fields', path='/photos', body_max_fields=1000, url_max_fields=1000),
                               dict(base, id='pattern', host=hosts[1], path='/files/{id}', url_max_fields=1000, body_max_fields=1000),
                               dict(base, id='expired', path='/entries', upload_oversize='prefix', expires_at='2025-01-01T00:00:00Z'),
                               dict(base, id='mixed', path='/mixed-policy', structured_oversize='reject', upload_oversize='prefix', no_expiry=True)]
    if review:
        exceptions[3]['path'] = '/forms/' + 'a' * 180
        stamp = '2025-01-01T00:00:00Z'
        cfg['mode'] = 'learn'
        paths = ['/api/v4/posts', '/plugins/playbooks/api/v0/query']
        findings = {'POST ' + path: dict(method='POST', path=path, example=path, rules=[dict(id=932125, argument='json.message')], count=8, with_login=8, clients=[1, 2], first_seen=stamp, last_seen=stamp) for path in paths}
        findings['POST ' + paths[0]]['local'] = 8
        findings['POST ' + paths[0]]['verified_local'] = 8
        record = {hosts[0]: dict(since=stamp, requests=20, paths={p:10 for p in paths}, findings=findings),
                  hosts[1]: dict(since=stamp, requests=20, dropped_login=1),
                  hosts[2]: dict(since=stamp, requests=8, findings={'POST ' + paths[1]: dict(findings['POST ' + paths[1]], local=8, verified_local=8, rules=[dict(id=913100, argument='q')])})}
        Path(directory, 'learning.json').write_text(json.dumps(record))
    Path(directory, 'config.json').write_text(json.dumps(cfg))
    if shape == 'retained':

        rows = []
        for i, (path, local, rules) in enumerate([
                ('/api/import/northwind/batch', True, [933210]),
                ('/api/import/litwareinc/batch', True, [933210]),
                ('/unconfirmed/source', True, [933210]),
                ('/public/form', False, [933210]),
                ('/forms/multiple', False, [933210, 942100, 941100])]):
            rows.append(dict(v=1, id=f'form-request-{i}', time=f'2026-12-01T10:0{i}:00Z',
                             host=hosts[0], route_id='*.example', method='POST', path=path,
                             content_class='structured', client_ip_checked=True,
                             client_ip='192.168.1.4' if local else '192.0.2.1',
                             action='blocked', coverage='full', rule_details=True, status=403,
                             matches=[dict(rule_id=r, targets=['ARGS:json.payload.groups.rows.3.value']) for r in rules]))
        for i, (path, kind, cls, local) in enumerate([('/photos','body','upload',True),('/public-data','body','structured',True),('/entries','fields','structured',True)]):
            rows.append(dict(v=1, id=f'large-{i}', time='2026-12-01T10:10:00Z', host=hosts[0],
                             method='POST', path=path, inspection_limit=kind, content_class=cls,
                             partial=kind, coverage='partial', action='oversize', client_ip_checked=True,
                             client_ip='192.168.1.4' if local else '192.0.2.1',
                             observed_body_bytes=80000 if kind=='body' else 15000,
                             body_fields=1250 if kind=='fields' else 0))
        rows.append(dict(v=1,id='stopped-upload',time='2026-12-01T10:12:00Z',host=hosts[1],method='POST',path='/attachments',observed_body_bytes=90000,action='oversize',inspection_limit='body',content_class='upload',status=413,limit_action='blocked',upload_confirmed=True,client_ip_checked=True,client_ip='192.168.1.4'))
        rows.append(dict(rows[-1],id='pattern-upload',path='/files/12', matches=[dict(rule_id=933210, targets=['ARGS:caption'])]))
        rows.append(dict(rows[-1], id='grouped-size', host=hosts[0], path='/groups/{id}', matches=[]))
        rows.append(dict(rows[-1], id='small-field-count', path='/short-list', inspection_limit='fields', content_class='structured', body_fields=120, observed_body_bytes=2000))
        rows.append(dict(rows[2],id='scanner-probe',path='/probe',matches=[dict(rule_id=913100),dict(rule_id=949110)]))
        rows.append(dict(rows[3],id='unnamed',path='/unnamed',matches=[dict(rule_id=933210, targets=['ARGS:'])]))
        for row in rows:
            row['client_ip_verified'] = row['path'] not in ('/unconfirmed/source', '/public-data')
        Path(directory, 'events.jsonl.1').write_text(''.join(json.dumps(r)+'\n' for r in rows))
    return json.dumps([dict(ProxyType=1, RootOrMatchingDomain=h, MatchingDomainAlias=[],
                            Tags=['waf'], Disabled=False) for h in hosts]).encode()
