"""Small offline publication checks."""
from pathlib import Path
import os
from tempfile import TemporaryDirectory
from roll import catalog, digest, KEY, pack, serialize, targets, COUNT, STEP, checked_run

run = '2026-12-15T12:00Z'
payload = b'checked'
sha = digest(payload)
rows = {run: dict(run=run, maps=sha, columns=sha)}
with TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as tmp:
    target = Path(tmp) / 'sample.tar'
    pack(target, rows, {'prepared-' + sha + '.bin': payload})
    try:
        pack(target, rows, {'prepared-' + sha + '.bin': b'damaged'})
    except ValueError:
        pass
    else:
        raise AssertionError('Unverified archive')
wanted = targets(rows, {})
assert wanted[0] == run and len(wanted) == COUNT
assert checked_run(run) - checked_run(wanted[-1]) == (COUNT - 1) * STEP
for invalid in ([rows[run], rows[run]], [dict(rows[run], maps='wrong')], [dict(rows[run], run='2026-12-15T13:00Z')]):
    try:
        catalog(serialize(dict(version=1, key=KEY, runs=invalid)))
    except ValueError:
        pass
    else:
        raise AssertionError('Invalid catalog')
