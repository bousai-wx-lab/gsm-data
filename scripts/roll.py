"""Prepare a time-bounded dataset for one model. Keep weather grids out of Git."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import json
import os
import re
import sys
import tarfile
import time

sys.path.insert(0, str(Path.cwd() / 'scripts'))
from forecast import instant, stamp
from package_pages import prepared_json, prepared_assets
from point_blocks import point_assets
from update_maps import fully_prepared

KEY = 'gsm'
COUNT = 8 if KEY == 'msm' else 4
STEP = timedelta(hours=24 // COUNT)
HOST = 'https://bousai-wx-lab.github.io/'
HERE = HOST + KEY + '-data/'
VIEWER = HOST + 'weather-model-viewer/'
ROOT = Path(__file__).resolve().parents[1]
LIMIT = 995_000_000


def serialize(x):
    return (json.dumps(x, separators=(',', ':')) + '\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


def checked_run(run):
    dt = instant(run)
    if stamp(dt) != run or dt.minute or dt.hour % (24 // COUNT) or dt > datetime.now(timezone.utc):
        raise ValueError('Invalid forecast initialization')
    return dt


def hashed(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{64}', value):
        raise ValueError('Invalid hash')
    return value


def read(url, limit, expected=None):
    if not url.startswith((HERE, VIEWER)) or not 0 < limit <= 90_000_000:
        raise ValueError('Invalid asset')
    for attempt in range(3):
        try:
            target = url + ('?retry=' + str(attempt) if attempt else '')
            with urlopen(Request(target, headers={'Cache-Control': 'no-cache'}), timeout=40) as r:
                if r.geturl() != target or r.status != 200:
                    raise ValueError('Unexpected response')
                raw = r.read(limit + 1)
            if not 0 < len(raw) <= limit or expected and digest(raw) != expected:
                raise ValueError('Wrong asset')
            return raw
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def catalog(raw):
    index = prepared_json(raw)
    items = index['runs']
    if index['key'] != KEY or not 1 <= len(items) <= COUNT:
        raise ValueError('Unexpected catalog')
    result = {}
    for item in items:
        checked_run(item['run'])
        result[item['run']] = dict(run=item['run'], maps=hashed(item['maps']), columns=hashed(item['columns']))
    if len(result) != len(items) or list(result) != sorted(result, reverse=True):
        raise ValueError('Invalid catalog order')
    return result


def live():
    # All four catalogs are now live. A missing response must not discard history.
    return catalog(read(HERE + 'runs.json', 8192))


def inspect_pair(maps, cols, expected=None):
    m = prepared_json(maps)['models'][KEY]
    c = prepared_json(cols)
    checked_run(m['run'])
    if expected and m['run'] != expected:
        raise ValueError('Unexpected run')
    return m, c


def sources():
    # Copy only completed snapshots. A newer partial run remains in the viewer.
    result = {}
    raw = read(VIEWER + 'data/prepared-' + KEY + '.json', 160_000)
    source = prepared_json(raw)
    for suffix in ('', '-previous') if source.get('previousRun') else ('',):
        if suffix:
            raw = read(VIEWER + 'data/prepared-' + KEY + suffix + '.json', 160_000)
        try:
            cols = read(VIEWER + 'data/columns-' + KEY + suffix + '.json', 900_000)
        except HTTPError as e:
            if e.code == 404:
                continue
            raise
        m, c = inspect_pair(raw, cols)
        if fully_prepared(KEY, m, c):
            result[m['run']] = (serialize(dict(version=1, models={KEY:m})), cols)
    return result


def refs(m, c):
    for frame in m['frames'].values():
        for ref in frame.values():
            size = ref['bytes']
            if type(size) is not int or not 0 < size < 16_000_000:
                raise ValueError('Bad map length')
            yield 'prepared-', hashed(ref['sha']), size
    for which in ['upper', 'surface']:
        part = c[which]
        yield 'columns-', hashed(part['sha']), sum(p[0] for p in part['parts'])


def load_run(run, path, origin, maps, cols):
    m, c = inspect_pair(maps, cols, run)
    if not fully_prepared(KEY, m, c):
        raise ValueError('Incomplete initialization')
    (path / f'prepared-{KEY}.json').write_bytes(maps)
    (path / f'columns-{KEY}.json').write_bytes(cols)

    def get_one(job):
        prefix, expected, limit = job
        name = prefix + expected + '.bin'
        target = path / name
        if (target.is_file() and not target.is_symlink() and target.stat().st_size == limit
                and digest(target.read_bytes()) == expected):
            return
        if target.is_symlink():
            raise ValueError('No links')
        target.write_bytes(read(origin + 'data/' + name, limit, expected))

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(get_one, refs(m, c)))


def verified(run, path):
    maps = prepared_assets(path, KEY)
    name = f'prepared-{KEY}.json'
    m = prepared_json(maps[name])['models'][KEY]
    cols = point_assets(path, KEY, m, run)
    cn = f'columns-{KEY}.json'
    if m['run'] != run or not fully_prepared(KEY, m, prepared_json(cols[cn])):
        raise ValueError('Unverified forecast')
    mhash, chash = digest(maps[name]), digest(cols[cn])
    maps['prepared-' + mhash + '.json'] = maps.pop(name)
    cols['columns-' + chash + '.json'] = cols.pop(cn)
    return dict(run=run, maps=mhash, columns=chash), {**maps, **cols}


def restore(run, ref, path):
    def get_index(prefix, code, limit):
        old = path / (prefix + KEY + '.json')
        if old.is_file() and not old.is_symlink() and old.stat().st_size <= limit:
            raw = old.read_bytes()
            if digest(raw) == code:
                return raw
        return read(HERE + 'data/' + prefix + code + '.json', limit, code)

    load_run(run, path, HERE, get_index('prepared-', ref['maps'], 160_000),
             get_index('columns-', ref['columns'], 900_000))


def pack(path, entries, files):
    items = {'index.html': (ROOT / 'index.html').read_bytes(),
             'runs.json': serialize(dict(version=1, key=KEY, runs=list(entries.values())))}
    if catalog(items['runs.json']) != entries:
        raise ValueError('Catalog cannot be read back')
    for name, raw in files.items():
        match = re.fullmatch(r'(?:prepared|columns)-([a-f0-9]{64})\.(?:json|bin)', name)
        if not match or digest(raw) != match[1]:
            raise ValueError('Invalid object')
        items['data/' + name] = raw
    with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as tar:
        for d in ['.', './data']:
            record = tarfile.TarInfo(d)
            record.type = tarfile.DIRTYPE
            record.mode = 0o755
            tar.addfile(record)
        for name, raw in sorted(items.items()):
            record = tarfile.TarInfo('./' + name)
            record.size = len(raw)
            record.mode = 0o644
            tar.addfile(record, BytesIO(raw))
    if path.stat().st_size >= LIMIT:
        raise ValueError('Archive exceeds size limit')
    with tarfile.open(path, 'r:') as tar:
        if tar.getnames() != ['.', './data'] + ['./' + n for n in sorted(items)]:
            raise ValueError('Unexpected archive member')
        for name, raw in items.items():
            member = tar.getmember('./' + name)
            if not member.isfile() or member.size != len(raw) or tar.extractfile(member).read() != raw:
                raise ValueError('Failed archive verification')
    print('Verified', KEY, len(entries), 'cycles', len(items), 'files', path.stat().st_size, 'bytes')

def output(key, value):
    with open(os.environ['GITHUB_OUTPUT'], 'a') as f:
        print(f'{key}={json.dumps(value,separators=(",",":")) if not isinstance(value,str) else value}', file=f)


def targets(current, previous):
    last = checked_run(max(set(current) | set(previous)))
    return [stamp(last - i * STEP) for i in range(COUNT)]


def plan(fill):
    previous, current = live(), sources()
    if not previous and not current:
        raise ValueError('No verified completed initialization')
    wanted = targets(current, previous)
    missing = [r for r in wanted if r not in current and r not in previous]
    changed = any(previous.get(r, {}).get('maps') != digest(m)
                  or previous.get(r, {}).get('columns') != digest(c)
                  for r, (m, c) in current.items() if r in wanted)
    # On regular runs, publish new data first. If an older cycle is unavailable
    # it must never become a prerequisite for publishing the next forecast.
    gaps = missing if fill else ([] if changed else missing[:1])
    page_changed = (os.environ.get('GITHUB_EVENT_NAME') == 'push'
                    and read(HERE, 20000) != (ROOT / 'index.html').read_bytes())
    print('Available', KEY, list(current), 'retained', list(previous), 'needed', gaps)
    output('gaps', gaps)
    output('changed', bool(changed or gaps or page_changed))
    output('previous', digest(serialize(previous)))


def seed_cycle(run, destination):
    from seed import prepare
    start = checked_run(run)
    if datetime.now(timezone.utc) - start > timedelta(hours=60):
        raise ValueError('Outside initialization window')
    path = destination / start.strftime('%Y%m%d%H')
    path.mkdir(parents=True)
    prepare(KEY, run, path)
    row, assets = verified(run, path)
    expected = {k for k in assets if k.endswith('.bin')} | {f'prepared-{KEY}.json', f'columns-{KEY}.json'}
    if set(p.name for p in path.iterdir()) != expected:
        raise ValueError('Unlisted file')
    print('Verified history', KEY, row['run'], len(assets))


def build(work):
    previous, current = live(), sources()
    if digest(serialize(previous)) != os.environ['EXPECTED']:
        raise ValueError('Published version changed while preparing this batch')
    entries, files = {}, {}
    staged = work / 'stage'
    staged.mkdir()
    for run in targets(current, previous):
        name = checked_run(run).strftime('%Y%m%d%H')
        source, cache = work / 'seed' / name, work / 'stored' / name
        if run in current or run in previous:
            if cache.is_symlink():
                raise ValueError('Cache path must not be a link')
            cache.mkdir(parents=True, exist_ok=True)
            if run in current:
                load_run(run, cache, VIEWER, *current[run])
            else:
                restore(run, previous[run], cache)
            source = cache
        elif not source.is_dir():
            continue
        row, assets = verified(run, source)
        entries[run] = row
        files.update(assets)
        # New cache only contains verified, referenced assets.
        out = staged / name
        out.mkdir()
        for path in [f'prepared-{KEY}.json', f'columns-{KEY}.json']:
            (out / path).write_bytes((source / path).read_bytes())
        for path, raw in assets.items():
            if path.endswith('.bin'):
                (out / path).write_bytes(raw)
    if not entries or (previous and max(entries) < max(previous)):
        raise ValueError('Publication would lose the latest forecast')
    pack(work / 'artifact.tar', entries, files)
    output('snapshot', digest(serialize(entries)))
    print('Published selection', list(entries))


if __name__ == '__main__':
    command = sys.argv[1]
    work = Path(os.environ['RUNNER_TEMP']).resolve() / 'weather'
    if command == 'plan':
        plan(os.environ.get('FILL') == 'true')
    elif command == 'seed':
        seed_cycle(sys.argv[2], work / 'seed')
    elif command == 'build':
        work.mkdir(exist_ok=True)
        build(work)
    else:
        raise ValueError('Unknown operation')
