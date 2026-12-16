"""Prepare a time-bounded dataset for one model. Keep weather grids out of Git."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path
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
import model_feed

KEY = 'gsm'
COUNT = 8 if KEY == 'msm' else 4
STEP = timedelta(hours=24 // COUNT)
HOST = 'https://bousai-wx-lab.github.io/'
HERE = HOST + KEY + '-data/'
VIEWER = HOST + 'weather-model-viewer/'
ROOT = Path(__file__).resolve().parents[1]
LIMIT = 995_000_000
OBJECT = re.compile(r'(?:[a-zA-Z0-9-]+\.(?:json|bin)|ifs-[0-9]{10}-[a-z_]+_[0-9]{2,4}hPa\.om)')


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


def snapshot(expected=None):
    '''Use our own last successful publication, never an empty data set.'''
    for attempt in range(8):
        try:
            raw = read(HERE + 'release.json', 1_250_000)
            site = HERE
        except HTTPError as error:
            # Migrate once, only while the original verified release is live.
            if error.code != 404 or os.environ.get('GITHUB_EVENT_NAME') != 'push':
                raise
            raw = read(VIEWER + 'release.json', 750_000)
            site = VIEWER
        index = json.loads(raw)
        if site == VIEWER:
            if index.get('commit') != '2eb1fcfe47cf16e3a2a06f2bd6b982ceec65d8eb':
                raise ValueError('Missing migration source')
        elif index.get('version') != 1 or index.get('key') != KEY:
            raise ValueError('Unexpected data site')
        if not expected or digest(raw) == expected:
            return site, digest(raw), index
        time.sleep(5)
    raise ValueError('Unexpected deployment while building')


def reader(site, index, cache=None):
    def previous(name, limit):
        if not OBJECT.fullmatch(name):
            raise ValueError('Invalid object name')
        ref = index['files'].get('data/' + name)
        if not ref:
            return None
        size = ref['bytes']
        if not 0 < size <= limit:
            raise ValueError('Oversized object')
        sha = hashed(ref['sha256'])
        if cache:
            old = cache / name
            if old.is_file() and not old.is_symlink() and old.stat().st_size == size:
                raw = old.read_bytes()
                if digest(raw) == sha:
                    return raw
        raw = read(site + 'data/' + name, size, sha)
        if len(raw) != size:
            raise ValueError('Wrong previous size')
        return raw
    return previous


def entries(index, site):
    if site == VIEWER:
        return live()
    ref = index['files']['runs.json']
    return catalog(read(HERE + 'runs.json', 8192, hashed(ref['sha256'])))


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


def package_data(entries, files, live_files, commit):
    if not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('Invalid deployment revision')
    items = {'index.html': (ROOT / 'index.html').read_bytes(),
             'runs.json': serialize(dict(version=1, key=KEY, runs=list(entries.values())))}
    if catalog(items['runs.json']) != entries:
        raise ValueError('Catalog cannot be read back')
    for name, raw in files.items():
        match = re.fullmatch(r'(?:prepared|columns)-([a-f0-9]{64})\.(?:json|bin)', name)
        if not match or digest(raw) != match[1]:
            raise ValueError('Invalid object')
        items['data/' + name] = raw
    # The active map, its previous selection and the history share objects.
    # Only validated outputs of the model builder may enter this mapping.
    for name, raw in live_files.items():
        if not OBJECT.fullmatch(name):
            raise ValueError('Invalid live name')
        if items.setdefault('data/' + name, raw) != raw:
            raise ValueError('Conflicting data')
    records = {name: dict(bytes=len(items[name]), sha256=digest(items[name])) for name in sorted(items)}
    items['release.json'] = serialize(dict(version=1, key=KEY, commit=commit, files=records))
    if len(items['release.json']) > 1_250_000:
        raise ValueError('Inventory too large')
    return items


def archive_size(sizes):
    # USTAR has two directory entries and two end blocks, padded to 10 KiB.
    blocks = 4 + sum(1 + (size + 511) // 512 for size in sizes)
    return ((blocks + 19) // 20) * 10240


def pack(path, items):
    size = archive_size(map(len, items.values()))
    if size >= LIMIT:
        raise ValueError('Archive would exceed size limit')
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
    if path.stat().st_size != size or size >= LIMIT:
        raise ValueError('Archive exceeds size limit')
    with tarfile.open(path, 'r:') as tar:
        if tar.getnames() != ['.', './data'] + ['./' + n for n in sorted(items)]:
            raise ValueError('Unexpected archive member')
        for name, raw in items.items():
            member = tar.getmember('./' + name)
            if not member.isfile() or member.size != len(raw) or tar.extractfile(member).read() != raw:
                raise ValueError('Failed archive verification')
    print('Verified', KEY, len(catalog(items['runs.json'])), 'cycles', len(items), 'files', path.stat().st_size, 'bytes')

def output(key, value):
    with open(os.environ['GITHUB_OUTPUT'], 'a') as f:
        print(f'{key}={json.dumps(value,separators=(",",":")) if not isinstance(value,str) else value}', file=f)


def targets(current, previous):
    last = checked_run(max(set(current) | set(previous)))
    return [stamp(last - i * STEP) for i in range(COUNT)]


def plan(fill):
    site, snapshot_id, index = snapshot()
    previous = entries(index, site)
    state = model_feed.inspect(KEY, reader(site, index))
    wanted = targets({}, previous)
    missing = [r for r in wanted if r not in previous]
    changed = (site == VIEWER or state['changed'] or index['commit'] != os.environ['GITHUB_SHA'])
    # Backfill cannot be a dependency of a new forecast.
    gaps = [] if changed else missing if fill else missing[:1]
    print('Latest', KEY, state['old']['run'], 'pending', state['pending'], 'missing', gaps)
    output('gaps', gaps)
    output('changed', bool(changed or gaps))
    output('previous', snapshot_id)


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
    phase = os.environ['PHASE']
    site, snapshot_id, index = snapshot(hashed(os.environ['EXPECTED']))
    previous = entries(index, site)
    store = work / 'stored'
    if store.is_symlink() or (store / 'live').is_symlink():
        raise ValueError('Invalid cache')
    target = work / 'active'
    result = model_feed.build(
        KEY, target, reader(site, index, store / 'live'), phase, site == VIEWER)
    if result is None:
        if phase != 'finish':
            raise ValueError('No live selection')
        return
    active, model, complete, more = result
    maps, columns = f'prepared-{KEY}.json', f'columns-{KEY}.json'
    run = model['run']
    # A current complete run is promoted immediately. An incoming partial
    # run cannot displace a completed cycle, including during source outages.
    current = {run: dict(run=run, maps=digest(active[maps]), columns=digest(active[columns]))} if complete else {}
    if run < max(previous):
        raise ValueError('Active forecast is behind its own history')
    entries_out, files = {}, {}
    staged = work / 'stage'
    staged.mkdir()
    wanted = targets(current, previous)
    # Retain the last working observation across holes until backfill succeeds.
    for stamp_text in dict.fromkeys([*wanted, *previous]):
        if len(entries_out) == COUNT:
            break
        name = checked_run(stamp_text).strftime('%Y%m%d%H')
        source, cache = work / 'seed' / name, store / name
        if stamp_text in current:
            source = target
        elif stamp_text in previous:
            if cache.is_symlink():
                raise ValueError('Cache path must not be a link')
            cache.mkdir(parents=True, exist_ok=True)
            restore(stamp_text, previous[stamp_text], cache)
            source = cache
        elif not source.is_dir():
            continue
        row, assets = verified(stamp_text, source)
        entries_out[stamp_text] = row
        files.update(assets)
        out = staged / name
        out.mkdir()
        for path in [maps, columns]:
            (out / path).write_bytes((source / path).read_bytes())
        for path, raw in assets.items():
            if path.endswith('.bin'):
                (out / path).write_bytes(raw)
    if not entries_out or max(entries_out) < max(previous) or len(entries_out) < len(previous):
        raise ValueError('Publication would lose verified history')
    if not complete:
        prior = max(entries_out)
        if prior >= run:
            raise ValueError('Partial cycle would replace completed forecast')
        row = entries_out[prior]
        # Alias the verified history indexes only. No second set of grids.
        active[f'prepared-{KEY}-previous.json'] = files['prepared-' + row['maps'] + '.json']
        active[f'columns-{KEY}-previous.json'] = files['columns-' + row['columns'] + '.json']
        inventory = prepared_json(active[maps])
        inventory['previousRun'] = prior
        active[maps] = serialize(inventory)
    items = package_data(entries_out, files, active, os.environ['GITHUB_SHA'])
    next_id = digest(items['release.json'])
    output('more', more)
    if next_id == snapshot_id and phase == 'finish':
        print('No additional verified times')
        return
    pack(work / 'artifact.tar', items)
    current_cache = staged / 'live'
    current_cache.mkdir()
    for name, raw in active.items():
        (current_cache / name).write_bytes(raw)
    output('snapshot', next_id)
    print('Published selection', list(entries_out), 'active', run, 'more', more)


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
