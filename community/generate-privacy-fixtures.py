"""Regenerate the shared test vectors (synthetic only) and pinned rule inventory."""
import hashlib, json, pathlib, re, sys
root=pathlib.Path(__file__).resolve().parent
spec=json.loads((root/'privacy.json').read_text())
spec['classes']={}
base=pathlib.Path(sys.argv[1]); ids=set()
spec['token_min_length']=16
spec['token_pattern']=r'^[A-Za-z0-9_+=-]+$'
for f in base.rglob('*.conf'):
    active='\n'.join(l for l in f.read_text().splitlines() if not l.lstrip().startswith('#'))
    ids.update(map(int,re.findall(r'\bid\s*:\s*[\'\"]?(\d+)',active)))
for name,family in [('protocol',920),('traversal',930),('rfi',931),('command',932),('php',933),('xss',941),('sqli',942)]:
    spec['classes'][name]=sorted(i for i in ids if i//1000==family)
(root/'privacy.json').write_text(json.dumps(spec,indent=2)+'\n')
p={'schema':spec['proposal_schema'],'service':'mattermost','profile_version':3,'kind':'exception','rules':[942100],'target_class':'sqli','argument':'json.message','method':'POST','path':'/api/v4/posts'}
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
v=[]
def case(name,patch,out=None,error=''):
    q=p|patch;v.append({'name':name,'input':q,'output':'' if error else canon(q if out is None else q|out),'error':error})
case('ordinary',{})
for token in ['123','deadbeef','550e8400-e29b-41d4-a716-446655440000','abcdefghijklmnopqrstuvwxyz','dGVzdFNlY3JldFRva2VuMTIz','eyJhbGciOiJIUzI1NiJ9.payload.signature','team%2Fprivate','name@example.org','192.0.2.1','[2001:db8::1]','company.example','x'*65,'Ab3Def4Ghi5Jkl6Mno7Pqr8']:
    case('hide-'+token,{'path':'/api/'+token+'/view'},{'path':'/api/*/view'})
case('flow-name-residual',{'service':'authentik','path':'/if/flow/company-login/','argument':'next','method':'GET'})
case('interior-stars',{'path':'/api/v4/users/*/posts/*/set_unread','argument':'json.message'})
case('field-id',{'argument':'json.123.message'},{'argument':'json.*.message'})
case('field-mail',{'argument':'json.name@example.org'},{'argument':'json.*.org'})
case('service-domain',{'service':'private.example'},error='Use a public service ID, not a domain, address or token.')
case('query',{'path':'/api/posts?secret=123'},error='Remove the query string or fragment before sharing this path.')
case('all-rule',{'target_class':'secret','rules':[]},error='This exception is not safe to publish; it must stay local.')
case('unknown-rule',{'rules':[942999]},error='This exception is not safe to publish; it must stay local.')
case('base64-no-digits',{'path':'/api/QWxhZGRpbjpvcGVu/view'},{'path':'/api/*/view'})
case('empty-body',{'rules':[920180],'argument':'','target_class':'protocol','protocol':'empty-body'})
case('body-form',{'rules':[920420],'argument':'','target_class':'protocol','protocol':'body-form'})
case('unknown-variant',{'rules':[920420],'argument':'','target_class':'protocol','protocol':'unknown-variant'},error='This exception is not safe to publish; it must stay local.')
# Keep independently hand-authored regression vectors, including UTF-8 boundaries.
names={row['name'] for row in v}
v.extend(row for row in json.loads((root/'testdata/privacy.json').read_text()) if row['name'] not in names)
for row in v:
    row['fingerprint']='' if row['error'] else hashlib.sha256(('waf-profile-proposal/v2\n'+row['output']).encode()).hexdigest()
(root/'testdata/privacy.json').write_text(json.dumps(v,indent=2)+'\n')
