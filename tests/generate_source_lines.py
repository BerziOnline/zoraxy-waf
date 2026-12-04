"""Generate pinned source anchors and test-file existence, never rule facts.
Only public source downloads are used; no GitHub API. Run from a project checkout.
"""
import hashlib,io,json,pathlib,re,subprocess,tarfile
root=pathlib.Path(__file__).resolve().parents[1]
module=pathlib.Path(subprocess.check_output(['go','list','-m','-f','{{.Dir}}','github.com/corazawaf/coraza-coreruleset/v4'],text=True).strip())
version=subprocess.check_output(['go','list','-m','-f','{{.Version}}','github.com/corazawaf/coraza-coreruleset/v4'],text=True).strip()
assert re.fullmatch(r'v\d+\.\d+\.\d+',version)
archive=subprocess.check_output(['curl','--fail','--silent','--show-error','--max-time','120',f'https://codeload.github.com/coreruleset/coreruleset/tar.gz/refs/tags/{version}'])
tar=tarfile.open(fileobj=io.BytesIO(archive));names=set(tar.getnames());prefix=f'coreruleset-{version[1:]}'
out={}
for file in sorted((module/'rules/@owasp_crs').glob('REQUEST-*.conf')):
    raw=tar.extractfile(f'{prefix}/rules/{file.name}').read().decode()
    anchors={};start=None
    for i,line in enumerate(raw.splitlines(),1):
        if line.lstrip().startswith('#'):continue
        if line.startswith('SecRule '):start=i
        m=re.search(r'\bid:(\d+)',line)
        if m and start:anchors[m[1]]=start
    tested=[int(i) for i in anchors if f'{prefix}/tests/regression/tests/{file.stem}/{i}.yaml' in names]
    out[file.name]={'sha256':hashlib.sha256(file.read_bytes()).hexdigest(),'version':version,'lines':anchors,'tested':sorted(tested)}
(root/'internal/engine/coraza/source-lines.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
print('Pinned source:',len(out),'files;',sum(len(v['lines']) for v in out.values()),'anchors;',sum(len(v['tested']) for v in out.values()),'regression files')
