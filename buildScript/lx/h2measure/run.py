"""Launch independent replicas. Use an empty output directory per campaign."""
import concurrent.futures
import csv
import os
from pathlib import Path
import subprocess as sp
import sys

base = Path(sys.argv[1]).resolve()
variant = sys.argv[2]
profile = len(sys.argv) > 3 and sys.argv[3] == 'profile'
output = base / variant / ('profiles' if profile else 'samples')
output.mkdir()
fields = ('second elapsed_ms heap_alloc heap_inuse sampled_peak_alloc rss_hwm goroutines sockets '
          'client_conn tls_conn readers writers readloops health_armed health_fired '
          'pool_armed pool_fired handlers opened duration_ms').split()
tasks = [('seq', n) for n in (50, 100, 500, 1000)]
tasks += [(m, 100 if m == 'concurrent' else 50)
          for m in ('concurrent', 'suspend', 'teardown', 'reset', 'reject', 'cancel', 'transfer')]


def run(job):
    mode, n, rep = job
    d = output / f'{mode}-{n}-{rep}'
    d.mkdir()
    env = dict(os.environ, GOMAXPROCS='1', GOGC='100', NF_GATE=str(base / 'gate'),
               NF_MODE=mode, NF_N=str(n), NF_PROFILE='1' if profile else '', NF_SMOKE='')
    args = [str(base / variant / 'measure.test'), '-test.run=^TestNFMeasure$', '-test.timeout=6m']
    if profile:
        args.append('-test.memprofilerate=1')
    with (d / 'run.log').open('w') as log:
        sp.run(args, cwd=d, env=env, stdout=log, stderr=sp.STDOUT, check=True)
    rows = [list(map(int, line.split()[1:])) for line in (d / 'run.log').read_text().splitlines()
            if line.startswith('ROW ')]
    assert all(len(r) == len(fields) for r in rows)
    assert [r[0] for r in rows] == [-1, 0, 1, 5, 7, 10, 30, 34, 60]
    print(variant, *job, rows[1][8], rows[-1][8], flush=True)
    return [[variant, mode, n, rep, *r] for r in rows]


jobs = [('seq', 50, 1)] if profile else [(m, n, r) for r in range(1, 6) for m, n in tasks]
with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
    with (output / 'data.csv').open('w') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(['variant', 'mode', 'sessions', 'replica', *fields])
        for result in pool.map(run, jobs):
            writer.writerows(result)
