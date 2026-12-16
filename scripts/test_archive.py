"""Small offline publication checks."""
from pathlib import Path
import os
from tempfile import TemporaryDirectory
from roll import package_data, catalog, digest, KEY, pack, serialize, COUNT, STEP, checked_run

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
assert STEP.total_seconds() == (10800 if KEY == 'msm' else 21600)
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

from datetime import timedelta, datetime, timezone
from forecast import stamp

# Plan from a recent cycle so checks remain useful as old forecasts expire.
last = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
recent = {stamp(last): rows[run]}
site = {'commit': 'c', 'files': {'data/sample': {'bytes': 12_000_000}}}
first = stamp(last-2*STEP)
day = (last-2*STEP).strftime('%Y/%m/%d/%H00Z/')
sample = ('<ListBucketResult><IsTruncated>false</IsTruncated><CommonPrefixes>'
          '<Prefix>data_run/jma_gsm/' + day + '</Prefix></CommonPrefixes></ListBucketResult>').encode()
with patch.object(roll, 'get', return_value=sample):
    assert roll.listed_cycles(last) == {first}
    assert roll.backfill(recent, site, True) == [first]
with patch.object(roll, 'get', side_effect=OSError):
    assert roll.backfill(recent, site, True) == []

with patch.object(roll, 'listed_cycles', return_value={stamp(last-STEP)}):
    for changed in (True, False):
        output = {}
        with patch.object(roll, 'snapshot', return_value=(roll.HERE, sha, site)), \
                patch.object(roll, 'entries', return_value=recent), \
                patch.object(roll.model_feed, 'inspect', return_value=dict(old=dict(run=stamp(last)), pending=changed, changed=changed)), \
                patch.object(roll, 'output', side_effect=output.__setitem__), patch.dict(os.environ, GITHUB_SHA='c', GITHUB_EVENT_NAME='schedule'):
            roll.plan(False)
        assert output['changed'] and bool(output['gaps']) != changed
        if not changed:
            assert output['gaps'][0].split(',')[0] == stamp(last - STEP)

    assert not roll.backfill(recent, dict(site, atCapacity=1), False)
    with patch.object(roll, 'site_size', return_value=900_000_001):
        assert not roll.backfill(recent, site, True)
    with patch.object(roll, 'site_size', return_value=900_000_000):
        assert roll.backfill(recent, site, True)


# The second wave must wait for the exact first publication, even if
# it is still missing after eight reads. An unrelated release never wins.
stale = serialize(dict(version=1, key=KEY, files={}))
published_index = serialize(dict(version=1, key=KEY, files={}, commit='c'))
with patch.dict(os.environ, PHASE='finish'), patch.object(roll.time, 'sleep'), \
        patch.object(roll, 'read', side_effect=[stale]*9 + [published_index]):
    assert roll.snapshot(digest(published_index))[1] == digest(published_index)
with patch.dict(os.environ, PHASE='finish'), patch.object(roll.time, 'sleep'), \
        patch.object(roll, 'read', return_value=stale):
    try:
        roll.snapshot(digest(published_index))
    except ValueError:
        pass
    else:
        raise AssertionError('Mismatched release accepted')

# A skipped cycle must displace older history, including at full capacity.
from contextlib import nullcontext
head, hole, old, tail = [stamp(last - i * STEP) for i in range(4)]
full = dict(site, atCapacity=1, files={'data/sample': {'bytes': 928_777_709}})
with (patch.object(roll, 'listed_cycles', return_value={hole, old, tail}) if KEY == 'gsm' else nullcontext()):
    for bulk in (False, True):
        assert roll.backfill({head: {}, old: {}}, full, bulk) == [hole]
        assert roll.backfill({head: {}, tail: {}}, full, bulk) == [hole, old]
        assert roll.backfill({head: {}, hole: {}}, full, bulk) == []
    # A fresh jump from an older complete forecast must repair its gap now.
    output = {}
    state = dict(old=dict(run=old), native=dict(run=head), pending=True, changed=True)
    with patch.object(roll, 'snapshot', return_value=(roll.HERE, sha, full)), \
            patch.object(roll, 'entries', return_value={old: {}, tail: {}}), \
            patch.object(roll.model_feed, 'inspect', return_value=state), \
            patch.object(roll, 'output', side_effect=output.__setitem__), patch.dict(os.environ, GITHUB_SHA='c'):
        roll.plan(False)
    assert output['changed'] and output['gaps'] == [hole]

if KEY == 'gsm':
    import seed
    spatial = dict(reference_time=hole, completed=True, variables=['sample'],
                   valid_times=seed.prepared_times(KEY, checked_run(hole)))
    with patch.object(roll, 'listed_cycles', return_value=set()), patch.object(seed, 'fetch', return_value=serialize(spatial)):
        assert roll.backfill({head: {}, old: {}}, full, False) == [hole]
        spatial['completed'] = False
        seed.fetch.return_value = serialize(spatial)
        assert not roll.backfill({head: {}, old: {}}, full, False)
    spatial['completed'] = True
    with patch.object(seed, 'fetch', side_effect=[HTTPError('archive', 404, 'Absent', None, None), serialize(spatial)]):
        assert seed._plan(KEY, hole)['times'] == spatial['valid_times']

# Execute the real sorting, budget and packaging path with tiny stand-ins.
# No smaller, older forecast may slip past the first one that does not fit.
for complete in (False, True):
    with TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as tmp:
        work = Path(tmp)
        model = dict(run=head)
        indices = {f'prepared-{KEY}.json': serialize(dict(version=1, models={KEY: model})),
                   f'columns-{KEY}.json': b'{}'}
        def sample_row(value, folder):
            raw = value.encode() * (3000 if value == old else 1)
            for name, data in indices.items():
                (folder / name).write_bytes(data)
            return (dict(run=value, maps=digest(indices[f'prepared-{KEY}.json']),
                         columns=digest(indices[f'columns-{KEY}.json'])),
                    {**{name.split('-')[0] + '-' + digest(data) + '.json': data
                        for name, data in indices.items()}, 'prepared-' + digest(raw) + '.bin': raw})

        (work / 'active').mkdir()
        for value in (hole, head):
            (work / 'seed' / checked_run(value).strftime('%Y%m%d%H')).mkdir(parents=True)
        published = {}
        with patch.dict(os.environ, PHASE='first', EXPECTED=sha, GITHUB_SHA='a'*40), \
                patch.object(roll, 'snapshot', return_value=(roll.HERE, sha, site)), \
                patch.object(roll, 'entries', return_value={old: {}, tail: {}}), \
                patch.object(roll.model_feed, 'build', return_value=(dict(indices), model, complete, False)), \
                patch.object(roll, 'restore'), patch.object(roll, 'verified', side_effect=sample_row), \
                patch.object(roll, 'pack', side_effect=lambda path, items: published.update(items)), \
                patch.object(roll, 'output'), patch.object(roll, 'LIMIT', 30_720):
            roll.build(work)
        assert list(catalog(published['runs.json'])) == ([head, hole] if complete else [hole])
        assert roll.prepared_json(published['release.json'])['atCapacity'] == 1
        if not complete:
            assert roll.prepared_json(published[f'data/prepared-{KEY}.json'])['previousRun'] == hole

# The active run shares blocks with history. Check accounting with aliases,
# an exact rejection at the limit, and space for a smaller older cycle.
shared = 'prepared-' + sha + '.bin'
active = {shared: payload, 'prepared-' + KEY + '.json': b'index'}
budget = roll.Budget(active)
assert budget.accept(rows[run], {shared: payload})
for flag in [True, False]:
    items = package_data(rows, {shared: payload}, active, 'a' * 40, flag)
    assert sum(map(len, items.values())) == budget.public_bytes
    assert roll.archive_size(map(len, items.values())) == budget.archive_bytes
second = dict(rows[run], run=stamp(checked_run(run)-STEP))
with patch.object(roll, 'LIMIT', budget.archive_bytes + 20_480):
    assert not budget.accept(second, {'large': b'L' * 30_000})
    assert budget.count == 1 and 'data/large' not in budget.sizes
    assert budget.accept(second, {'small': b'S' * 300})

# Bound the expanded catalog and confirm actual JSON bytes at scale.
expanded = {}
budget = roll.Budget(active)
for i in range(COUNT):
    value = stamp(last-i*STEP)
    expanded[value] = dict(rows[run], run=value)
    assert budget.accept(expanded[value], {shared: payload})
items = package_data(expanded, {shared: payload}, active, 'a' * 40)
assert len(items['runs.json']) <= roll.CATALOG_LIMIT
assert sum(map(len, items.values())) == budget.public_bytes
assert roll.archive_size(map(len, items.values())) == budget.archive_bytes
assert catalog(items['runs.json']) == expanded
try:
    catalog(serialize(dict(version=1, key=KEY, runs=[*expanded.values(), second])))
except ValueError:
    pass
else:
    raise AssertionError('Catalog exceeds limit')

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
