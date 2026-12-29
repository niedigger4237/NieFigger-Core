"""Repeat the original S50 three-burst observation in five fresh processes per side."""
import concurrent.futures
import csv
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys

root = Path(__file__).resolve().parents[2]
box = root / 'source/sing-box'
pkg = box / 'transport/masque'
out = Path(sys.argv[1]).resolve()
out.mkdir()
tags = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_masque'
source = pkg / 'nf_soak_linux_test.go'
probe = out / 'soak.go'
probe.write_text(source.read_text() + """
func TestHeapRetention(t *testing.T) {
    collect := func() {
        runtime.GC()
        runtime.GC()
        var s runtime.MemStats
        runtime.ReadMemStats(&s)
        t.Logf("heap=%d objects=%d", s.HeapAlloc, s.HeapObjects)
    }
    collect()
    for range 3 {
        t.Run("measure",TestNFS50ConnectCycles)
        collect()
    }
    time.Sleep(2*time.Second)
    collect()
    time.Sleep(5*time.Second)
    collect()
    time.Sleep(27*time.Second)
    collect()
}
""")
baseline = out / 'client_h2.go'
baseline.write_bytes(sp.check_output(['git', 'show', '919512ac5b9cfbd21c5654b5a4628916c68c668b:source/sing-box/transport/masque/client_h2.go'], cwd=root))
for name in ('before', 'after'):
    changes = {str(source): str(probe)}
    if name == 'before':
        changes[str(pkg / 'client_h2.go')] = str(baseline)
        changes.update({str(p): '' for p in pkg.glob('nf_h2_health*.go')})
    manifest = out / (name + '.json')
    manifest.write_text(json.dumps({'Replace': changes}))
    sp.run(['go', 'test', '-c', '-mod=readonly', '-tags', tags, '-ldflags',
            (box / 'release/LDFLAGS').read_text().strip(), '-overlay', str(manifest),
            '-o', str(out / name), './transport/masque'], cwd=box, check=True)


def run(job):
    name, i = job
    log = sp.check_output([str(out / name), '-test.run=^TestHeapRetention$/^measure/^h2$', '-test.v', '-test.timeout=2m'],
                          text=True, cwd=out, env=dict(os.environ, GOMAXPROCS='4', GOGC='100'))
    (out / f'{name}-{i}.log').write_text(log)
    stats = re.findall(r'heap=(\d+) objects=(\d+)', log)
    assert len(stats) == 7 and log.count('S50 h2 cycles=24') == 3 and 'S50 h3' not in log
    return [name, i, *(heap for heap, _ in stats)]


jobs = [(name, i) for i in range(1, 6) for name in ('before', 'after')]
with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
    with (out / 'replay.csv').open('w') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(['variant', 'replica', 'initial', 'burst1', 'burst2', 'burst3_t0', 't2', 't7', 't34'])
        writer.writerows(pool.map(run, jobs))
