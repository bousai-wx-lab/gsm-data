"""Small offline publication checks."""
from pathlib import Path
import os
from tempfile import TemporaryDirectory
from roll import package_data, catalog, digest, KEY, pack, serialize, targets, COUNT, STEP, checked_run

run = '2026-12-15T12:00Z'
payload = b'checked'
sha = digest(payload)
rows = {run: dict(run=run, maps=sha, columns=sha)}
with TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as tmp:
    target = Path(tmp) / 'sample.tar'
    files = {'prepared-' + sha + '.bin': payload}
    items = package_data(rows, files, files, 'a' * 40)
    assert len(items) == 4
    pack(target, items)
    try:
        package_data(rows, {'prepared-' + sha + '.bin': b'damaged'}, {}, 'a' * 40)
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

# Only this model's verified deployment is a valid incremental source.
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

for changed, expected in [(True, []), (False, [wanted[1]])]:
    output = {}
    with patch.object(roll, 'snapshot', return_value=(roll.HERE, sha, {'commit': 'c'})), \
            patch.object(roll, 'entries', return_value=rows), \
            patch.object(roll.model_feed, 'inspect', return_value=dict(old=dict(run=run), pending=changed, changed=changed)), \
            patch.object(roll, 'output', side_effect=output.__setitem__), patch.dict(os.environ, GITHUB_SHA='c'):
        roll.plan(False)
    assert output['gaps'] == expected and output['changed']

with patch.object(roll, 'read', return_value=serialize(dict(version=1, key='wrong', files={}))):
    try:
        roll.snapshot()
    except ValueError:
        pass
    else:
        raise AssertionError('Cross-model snapshot accepted')
assert roll.archive_size([roll.LIMIT]) > roll.LIMIT
assert roll.archive_size([roll.LIMIT - 100000]) < roll.LIMIT

if KEY == 'ecmwf':
    name = 'ifs-2026121518-wind_u_component_850hPa.om'
    items = package_data(rows, {}, {name: payload}, 'a' * 40)
    with patch.object(roll, 'read', return_value=payload):
        read = roll.reader(roll.HERE, roll.prepared_json(items['release.json']))
        assert read(name, 100) == payload
        try:
            read('../' + name, 100)
        except ValueError:
            pass
        else:
            raise AssertionError('Unexpected path')
