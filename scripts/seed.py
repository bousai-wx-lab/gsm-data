"""Fill one missing completed run using the pinned viewer's native readers."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from urllib.error import HTTPError

import ifs_upper
import point_blocks
from forecast import (ARCHIVE, MODELS, SOURCE, UPPER, instant, jma_filename, stamp,
                      surface_fields, upper_fields, upper_hours)
from package_pages import prepared_json, prepared_times
from update_maps import DATASETS, fetch, fully_prepared, maps_complete, paired_times


def _plan(key, run):
    start = instant(run)
    if (key not in DATASETS or stamp(start) != run or start.minute
            or start.hour % (3 if key == 'msm' else 6)
            or start > datetime.now(timezone.utc)):
        raise ValueError('Invalid initialization')
    times = prepared_times(key, start)
    if key == 'gsm':
        # Historical data_run has one file per variable and no completed flag.
        # Require every native forecast time and input before reading the grids.
        url = f'{ARCHIVE}/{MODELS[key][0]}/{start:%Y/%m/%d/%H00Z}/meta.json'
        try:
            item = json.loads(fetch(url, 150_000))
        except HTTPError as error:
            if error.code not in (403, 404):
                raise
            return spatial_plan(key, run, start, times)
        required = {name for name, *_ in surface_fields(key).values() if name}
        required.add('precipitation')
        required.update(f'{name}_{level}hPa' for level in UPPER[key][3]
                        for name, *_ in upper_fields(level).values())
        if (instant(item['reference_time']) != start or item.get('completed', True) is not True
                or [instant(t) for t in item['valid_times']] != [instant(t) for t in times]
                or not required.issubset(item['variables'])):
            raise ValueError('Incomplete GSM archive')
        cells = point_blocks.point_cells(point_blocks.grid_for(key, True))
        return dict(run=run, times=times, complete=True, gsmCells=cells)
    return spatial_plan(key, run, start, times)


def spatial_ready(run):
    try:
        start = instant(run)
        spatial_plan('gsm', run, start, prepared_times('gsm', start))
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False


def spatial_plan(key, run, start, times):
    metadata = []
    for domain in DATASETS[key]:
        url = f'{SOURCE}/{domain}/{start:%Y/%m/%d/%H00Z}/meta.json'
        item = json.loads(fetch(url, 150_000))
        if (instant(item['reference_time']) != start or item.get('completed') is not True
                or not item.get('variables')):
            raise ValueError('Source initialization not ready')
        metadata.append(item)
    if paired_times(key, start, metadata) != times:
        raise ValueError('Incomplete source timeline')
    return dict(run=run, times=times, complete=True)


def _missing(name, limit):
    # This is a new isolated run; never import point values from another cycle.
    return None


def _build(key, plan, work):
    start = instant(plan['run'])
    if key == 'ecmwf':
        # Do not start a global extraction if the last upper step is still missing.
        ifs_upper.read_index(start, ifs_upper.hours(start)[-1])
        ifs_upper.stage(start, work, ifs_upper.decoder('libaec.so.0'))
        manifest = json.loads((work / 'ifs-upper.json').read_bytes())
        if ifs_upper.expected_assets(manifest)[0] != start:
            raise ValueError('Wrong IFS initialization')

    schedule = work / 'plan.json'
    schedule.write_text(json.dumps({'models': {key: plan}}))
    with ThreadPoolExecutor(max_workers=1) as pool:
        # Acquire GFS columns in parallel with the forecast maps, once per run.
        job = (pool.submit(point_blocks.start_gfs, work, plan, 'finish', _missing)
               if key == 'gfs' else None)
        subprocess.run(['node', '--max-old-space-size=4096', 'scripts/prepare-latest.mjs',
                        key, str(work), str(schedule), 'finish'], check=True, timeout=1800)
        model = prepared_json((work / f'prepared-{key}.json').read_bytes())['models'][key]
        if model['run'] != plan['run'] or not maps_complete(key, model):
            raise ValueError('Wrong or incomplete map initialization')
        columns = job.result() if job else None

    payload = {}
    if 'gsmCells' in plan and not (work / jma_filename(key, start)).is_file():
        raise ValueError('Missing regional GSM samples')
    if key in MODELS:
        # The JMA reader only needs the native upper timeline for this selection.
        frames = [{'end': model['times'][hour // MODELS[key][1]]}
                  for hour in upper_hours(key, start)]
        payload['upper'] = {key: [{'run': model['run'], 'frames': frames}]}
    if point_blocks.prepare_points(work, key, payload, 'finish', _missing, columns):
        raise ValueError('Point inputs still pending')
    index = prepared_json((work / f'columns-{key}.json').read_bytes())
    if not fully_prepared(key, model, index):
        raise ValueError('Incomplete point initialization')
    return model, index


def prepare(key: str, run: str, target: Path):
    """Populate an empty directory with just the two indexes and their binary files."""
    if not target.is_absolute() or target.is_symlink() or not target.is_dir() or any(target.iterdir()):
        raise ValueError('Expected an empty output directory')
    plan = _plan(key, run)
    with TemporaryDirectory(dir=target) as temp:
        work = Path(temp)
        model, index = _build(key, plan, work)
        names = {point_blocks.filename(index[part]) for part in ('surface', 'upper')}
        for frame in model['frames'].values():
            for ref in frame.values():
                if not re.fullmatch('[0-9a-f]{64}', ref['sha']):
                    raise ValueError('Invalid map reference')
                names.add('prepared-' + ref['sha'] + '.bin')
        for name in [*sorted(names), f'columns-{key}.json', f'prepared-{key}.json']:
            path = work / name
            if path.is_symlink() or not path.is_file():
                raise ValueError('Missing prepared asset')
            path.rename(target / name)
