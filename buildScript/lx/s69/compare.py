"""Linux, Go 1.26.12. Build isolated historical source snapshots, then measure loopback H2."""
import concurrent.futures as cf
import csv
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tarfile

here = Path(__file__).resolve().parent
root = here.parents[2]
work = Path(sys.argv[1]).resolve()
work.mkdir(parents=True, exist_ok=True)
revs = {
    'toolkit': '9c584fe9048a0453c270d5f7ef290bdd5c3656df',
    'hub': '37a9ec5bfd7fdca7e0a6ac49861cf4fa06003e42',
    's50': '919512ac5b9cfbd21c5654b5a4628916c68c668b',
    's501': 'e35619a63241d44ba012b2c688ae1f0178bf0775',
    's631': '960314e66cd809604bfd21f85e73dae1a8f226a7',
    's68': '8017886821c7f89fb7538d00d46be340b57ffc18',
}
tags = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_masque'
os.environ.update(GOWORK='off', GOTOOLCHAIN='local')
if os.environ.get("NF_S69"):
    revs={'s69': os.environ["NF_S69"]}


plain = os.environ.get("NF_PLAIN") == "1"
mode = "plain" if plain else "instrumented"
marker = work / "mode"
if marker.exists() and marker.read_text() != mode or not marker.exists() and any(work.iterdir()):
    raise SystemExit("Use separate directories for plain and instrumented runs")
marker.write_text(mode)


def build(name):
    dest = work / name
    dest.mkdir(exist_ok=True)
    if (dest / 'measure.test').exists():
        assert (dest / 'rev').read_text() == revs[name]
        return
    print('Building', name, flush=True)
    with sp.Popen(['git', 'archive', revs[name], 'source'], cwd=root, stdout=sp.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode='r|') as tf:
            tf.extractall(dest, filter='data')
    assert proc.returncode == 0
    box = dest / 'source/sing-box'
    m = box / 'transport/masque'
    def go(*args):
        return sp.check_output(['go', *args], cwd=box, text=True).strip()
    assert go('env','GOVERSION') == 'go1.26.12'
    assert go('list','-m','golang.org/x/net') == 'golang.org/x/net v0.64.0'
    if plain:
        # Same loopback traffic with the original x/net and no weak handles or profiles.
        original=(here/'retention_test.go').read_text()
        probe=original.replace('"golang.org/x/net/http2"','').replace('http2.NF','NF')
        probe=probe.replace('count != n','count != -1 && count != n').replace('nf69Timers.Load()', '-1')
        (dest/'plain_test.go').write_text(probe)
        manifest=dest/'plain.json'
        manifest.write_text(json.dumps({'Replace':{
            str(m/'nf_s69_plain_test.go'):str(dest/'plain_test.go'),
            str(m/'nf_s69_plain.go'):str(here.parent/'h2measure/plain.go')}}))
        (dest/'rev').write_text(revs[name])
        go('test','-c','-mod=readonly','-pgo=off','-tags',tags,'-ldflags',(box/'release/LDFLAGS').read_text().strip(),
           '-overlay',str(manifest),'-o',str(dest/'measure.test'),'./transport/masque')
        return
    net = work / 'net'
    if not net.exists():
        shutil.copytree(go('list','-m','-f','{{.Dir}}','golang.org/x/net'),net)
    h2 = net / 'http2'
    mod = dest/'probe.mod'
    shutil.copyfile(box/'go.mod', mod)
    shutil.copyfile(box/'go.sum', mod.with_suffix('.sum'))
    go('mod','edit','-modfile='+str(mod),'-replace=golang.org/x/net='+str(net))
    overlay={str(h2/'nf_probe.go'):str(here.parent/'h2measure/probe.go'),
             str(m/'nf_s69_measure_test.go'):str(here/'retention_test.go')}
    def instrument(file, edits):
        data = file.read_text()
        for old,new in edits:
            assert data.count(old)==1,old
            data=data.replace(old,new)
        out=dest/file.name
        out.write_text(data)
        overlay[str(file)]=str(out)
    instrument(h2/'transport.go',[
        ('go cc.readLoop()', 'nfObserve(cc); NFReaders.Add(1); go cc.readLoop()'),
        ('defer rl.cleanup()', 'defer NFReaders.Add(-1); defer rl.cleanup()'),
        ('func (cc *ClientConn) healthCheck() {','func (cc *ClientConn) healthCheck() { NFHealthFired.Add(1)'),
        ('t = time.AfterFunc(readIdleTimeout, cc.healthCheck)','NFHealthScheduled.Add(1); t = time.AfterFunc(readIdleTimeout, cc.healthCheck)'),
        ('cc.idleTimer = time.AfterFunc(unusedWaitTime-idleTime, func() {',
         'NFPoolScheduled.Add(1); cc.idleTimer = time.AfterFunc(unusedWaitTime-idleTime, func() { NFPoolFired.Add(1)')])
    instrument(m/'client_h2.go',[('if tlsConn.ConnectionState().NegotiatedProtocol',
                                'http2.NFObserveTLS(tlsConn); if tlsConn.ConnectionState().NegotiatedProtocol')])
    if (m/'nf_h2_health.go').exists():
        instrument(m/'nf_h2_health.go',[('c.timer = time.AfterFunc(', 'nf69Timers.Add(1); c.timer = time.AfterFunc('),
                                        ('c.timer.Stop()', 'c.timer.Stop(); nf69Timers.Add(-1)')])
    manifest=dest/'overlay.json'
    manifest.write_text(json.dumps({'Replace':overlay}))
    (dest/'rev').write_text(revs[name])
    go('test','-c','-mod=readonly','-pgo=off','-tags',tags,'-ldflags',(box/'release/LDFLAGS').read_text().strip(),
       '-overlay',str(manifest),'-modfile',str(mod),'-o',str(dest/'measure.test'),'./transport/masque')


def run(job):
    name,n,k=job
    dest=work/f'{name}-{n}-{k}'
    dest.mkdir(exist_ok=True)
    log=dest/'out'
    if not log.exists() or not log.read_text().endswith('PASS\n'):
        with log.open('w') as fp:
            sp.run([work/name/'measure.test','-test.run=^TestNF69Retention$','-test.timeout=20m'],cwd=dest,check=True,
                   stdout=fp,stderr=sp.STDOUT,env=dict(os.environ,NF_N=str(n),GOMAXPROCS='2',
                   NF_GATE=str(work/'gate'),NF_PROFILE='yes' if not plain and k==1 and n==5000 else ''))
    rows=[[name,revs[name],k,n]+line.split()[1:] for line in log.read_text().splitlines() if line.startswith('ROW ')]
    assert len(rows)==8 and all(len(r)==25 for r in rows)
    print(name,n,k,'done',flush=True)
    return rows


for name in revs:
    build(name)
jobs=[(name,n,k) for k in range(1,int(os.environ.get('NF_REPEATS',3))+1)
      for n in ((5000,) if plain else (50,100,500,1000,5000)) for name in revs]
with cf.ThreadPoolExecutor(max_workers=30) as executor, (work/'measurements.csv').open('w') as f:
    out=csv.writer(f,lineterminator='\n')
    out.writerow('revision sha run sessions sec actual_ms workload_ms before_gc alloc inuse rss highwater goroutines sockets fd serving created clientconn tls readers health_scheduled health_fired pool_scheduled pool_fired owned_health'.split())
    for rows in executor.map(run,jobs):
        out.writerows(rows)
        f.flush()
