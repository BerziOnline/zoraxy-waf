"""Verify public help links from runtime facts (needs curl and network access)."""
import json,pathlib,subprocess,sys
facts=json.loads(pathlib.Path(sys.argv[1]).read_text())
ids=[920180,920420,930120,932125,932230,932235,932250,932340,932370,932380,933210,942100,942151,942220]
urls={'https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/index.html'}
for i in ids:
    f=facts[str(i)];version=f['version'].split('/')[1]
    assert f.get('source_line',0)>0
    base=f'https://github.com/coreruleset/coreruleset/blob/v{version}'
    urls.add(f"{base}/rules/{f['file']}#L{f['source_line']}")
    urls.add(f"{base}/tests/regression/tests/{f['file'][:-5]}/{i}.yaml")
    if f.get('capec'):urls.add(f"https://capec.mitre.org/data/definitions/{f['capec']}.html")
results=[]
for url in sorted(urls):
    run=subprocess.run(['curl','-L','-sS','--retry','1','--max-time','30','-o','/dev/null','-w','%{http_code} %{url_effective}',url],text=True,capture_output=True)
    result={'url':url,'rc':run.returncode,'response':run.stdout,'error':run.stderr};results.append(result);print(json.dumps(result),flush=True)
pathlib.Path(sys.argv[2]).write_text(json.dumps(results,indent=2)+'\n')
sys.exit(0 if all(r['rc']==0 and r['response'].startswith('200 ') for r in results) else 1)
