"""Additional 5000-session check of the fixed build, with and without weak pointers."""
import os
import csv
import concurrent.futures
import subprocess as sp
import sys
from pathlib import Path

base = Path(sys.argv[1]).resolve()
# Reuse the two binaries and serialize the load phase via the same lock.
for variant in ('plain-after', 'after'):
    out = base / variant
    out.mkdir(parents=True)


def run(job):
    variant, rep = job
    out = base / variant
    log = out / f'{rep}.log'
    env = dict(os.environ, GOMAXPROCS='1', GOGC='100', NF_GATE=str(base / 'gate'),
               NF_MODE='seq', NF_N='5000', NF_PROFILE='', NF_SMOKE='')
    args = [str(base.parent / variant / 'measure.test'), '-test.run=^TestNFMeasure$', '-test.timeout=6m']
    with log.open('w') as dst:
        sp.run(args, env=env, cwd=out, stdout=dst, stderr=sp.STDOUT, check=True)
    lines = log.read_text().splitlines()
    assert lines[-1] == 'PASS'
    rows = [line.split()[1:] for line in lines if line.startswith('ROW ')]
    assert [int(row[0]) for row in rows] == [-1, 0, 1, 5, 7, 10, 30, 34, 60]
    return [[variant, 'seq', 5000, rep, *row] for row in rows]


jobs = [(v, i) for i in range(1, 6) for v in ('after', 'plain-after')]
with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
    with (base / 'long.csv').open('w') as f:
        header = (base.parent / 'after/samples/data.csv').read_text().splitlines()[0]
        f.write(header + '\n')
        writer = csv.writer(f, lineterminator='\n')
        for result in pool.map(run, jobs):
            writer.writerows(result)
