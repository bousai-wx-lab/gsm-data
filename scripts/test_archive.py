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

# A missed archive cycle cannot block the next source update.
from unittest.mock import patch
from urllib.error import HTTPError
import roll

with patch.object(roll, 'read', side_effect=HTTPError(roll.HERE, 404, 'Unavailable', None, None)):
    try:
        roll.live()
    except HTTPError:
        pass
    else:
        raise AssertionError('Existing catalog was reset')
for current, expected in [({run: (payload, payload)}, []), ({}, [wanted[1]])]:
    old = {wanted[2]: dict(rows[run], run=wanted[2])} if current else rows
    output = {}
    with patch.object(roll, 'live', return_value=old), patch.object(roll, 'sources', return_value=current), \
            patch.object(roll, 'output', side_effect=output.__setitem__), \
            patch.dict(os.environ, GITHUB_EVENT_NAME='schedule'):
        roll.plan(False)
    assert output['gaps'] == expected and output['changed']
