"""Run only the UI job from the canonical integration jobs, with a new output root."""
from pathlib import Path
import re
import subprocess
import sys
jobs = Path('tests/verify_integration.jobs').read_text().splitlines()
line = jobs[2]
for names in re.findall(r'for t in ([^;]+); do node tests/\$t', line):
    for name in names.split():
        assert Path('tests', name).is_file(), name
assert Path('community/integration-browser.sh').is_file()
old = 'build-dev/integration'
assert old in line
# Replace the complete directory segment only; never a script's name.
line = re.sub(r'(?<![\w/.-])' + re.escape(old) + r'(?=/)', 'build-dev/ops-ui/gate', line)
assert old not in line
out = Path('build-dev/ops-ui')
out.mkdir(parents=True, exist_ok=True)
(out / 'ui-command.txt').write_text(line)
with (out / 'ui-gate.log').open('w') as log:
    result = subprocess.run(['bash', '-c', line], stdout=log, stderr=subprocess.STDOUT)
(out / 'ui-gate.rc').write_text(str(result.returncode))
print('UI_RC=' + str(result.returncode))
sys.exit(result.returncode)
