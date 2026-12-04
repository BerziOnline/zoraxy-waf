#!/usr/bin/env python3
"""Foreground-only gates; logs and return codes stay readable after a lost connection."""
import argparse,json,os,pathlib,re,subprocess,sys,time
p=argparse.ArgumentParser();p.add_argument('group',choices=['go','ui','browser','focused','ops']);p.add_argument('out');args=p.parse_args()
root=pathlib.Path.cwd();out=root/args.out;out.mkdir(parents=True,exist_ok=True)
commands=[]
if args.group=='go':
 commands=[('vet','go vet -tags no_fs_access ./...'),('race','go test -json -race -count=1 -timeout 20m -tags no_fs_access ./...'),('service','go test -json -count=1 -tags no_fs_access ./internal/service/')]
elif args.group=='focused':commands=[('focused','go test -json -count=1 -tags no_fs_access ./internal/community ./internal/service -run "TestShield"')]
elif args.group=='ops':
 scripts=sorted(root.glob('tests/rule_help_*.cjs'));assert len(scripts)>=8
 commands=[('ops-build','go build -tags no_fs_access -o zoraxy-waf-plugin .')]+[(script.stem,'node '+str(script.relative_to(root))) for script in scripts]
 assert (root/'tests/ops_browser.cjs').is_file()
 modules=list(pathlib.Path.home().glob('.npm/_npx/*/node_modules/playwright'));assert modules
 os.environ['PLAYWRIGHT_MODULE']=str(modules[0]);os.environ['PLAYWRIGHT_CHANNEL']='bundled'
 commands.append(('ops-browser',f'node tests/ops_browser.cjs {args.out}/screenshots'))
elif args.group=='browser':commands=[('browser',f'bash community/integration-browser.sh {args.out}/journey')]
else:
 scripts=['js_strict_parse.cjs','rebase_test.cjs','field_policy_ui_test.cjs','ui_workflow_regressions.cjs','run_ui_smoke.cjs','ui_expiry_walkthrough.cjs','ui_fields_walkthrough.cjs','ui_walkthrough.cjs','ui_profiles_walkthrough.cjs']
 for script in scripts:assert (root/'tests'/script).is_file(),script
 assert (root/'community/integration-browser.sh').is_file()
 job=(root/'tests/verify_integration.jobs').read_text().splitlines()[2]
 # Only the complete output-directory prefix changes. Script names stay exact.
 job=job.replace('build-dev/integration',args.out)
 for script in scripts:assert script in job
 assert 'community/integration-browser.sh' in job
 commands=[('ui',job)]
results=[]
for name,command in commands:
 start=time.time();(out/(name+'.command')).write_text(command+'\n')
 with (out/(name+'.log')).open('w') as log:
  rc=subprocess.call(['bash','-c',command],stdout=log,stderr=subprocess.STDOUT)
 (out/(name+'.rc')).write_text(str(rc)+'\n')
 events=[]
 for line in (out/(name+'.log')).read_text().splitlines():
  try:
   event=json.loads(line)
   if isinstance(event,dict): events.append(event)
  except (ValueError,TypeError): pass
 results.append({'name':name,'command':command,'rc':rc,'seconds':round(time.time()-start,3),'tests_pass':sum(e.get('Action')=='pass' and 'Test'in e for e in events),'tests_fail':sum(e.get('Action')=='fail' and 'Test'in e for e in events),'tests_skip':sum(e.get('Action')=='skip' and 'Test'in e for e in events),'packages_pass':sum(e.get('Action')=='pass' and 'Test'not in e for e in events)})
 (out/'results.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(results[-1]),flush=True)
sys.exit(any(row['rc']!=0 for row in results))
