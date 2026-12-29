"""Compile a disposable Linux probe with the same pinned Go sources on both sides."""
import json
import subprocess as sp
import sys
import shutil
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[2]
box = root / 'source/sing-box'
masque = box / 'transport/masque'
base = '919512ac5b9cfbd21c5654b5a4628916c68c668b'
tags = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_masque'
dest = Path(sys.argv[1]).resolve()
plain = sys.argv[2] in ('plain-before', 'plain-after')
variant = sys.argv[2].removeprefix('plain-')
assert variant in ('before', 'after', 'stop-health', 'no-pool', 'both')
dest.mkdir(parents=True, exist_ok=True)
overlay = {}


def replace(src, old, new):
    if src.count(old) != 1:
        raise ValueError('unexpected version at ' + old)
    return src.replace(old, new)


def inject(path, src):
    output = dest / path.name
    output.write_text(src)
    overlay[str(path)] = str(output)


def cmd(*args):
    return sp.check_output(args, cwd=box, text=True).strip()


assert cmd('go', 'env', 'GOVERSION') == 'go1.26.12'
assert cmd('go', 'list', '-mod=readonly', '-m', 'golang.org/x/net') == 'golang.org/x/net v0.64.0'
extra = []
test = masque / 'nf_retention_test.go'
if plain:
    overlay[str(masque / 'nf_plain_test.go')] = str(here / 'plain.go')
    probe = (here / 'measure_test.go').read_text().replace('"golang.org/x/net/http2"', '')
    inject(test, probe.replace('http2.NF', 'NF'))
else:
    h2 = Path(cmd('go', 'list', '-mod=readonly', '-f', '{{.Dir}}', 'golang.org/x/net/http2'))
    # Go does not allow overlays on the module cache. Use an identical
    # scratch copy and an alternate modfile, never edit either original.
    copy = dest / 'net'
    shutil.copytree(h2.parent, copy)
    h2 = copy / 'http2'
    mod = dest / 'probe.mod'
    shutil.copyfile(box / 'go.mod', mod)
    shutil.copyfile(box / 'go.sum', mod.with_suffix('.sum'))
    cmd('go', 'mod', 'edit', '-modfile=' + str(mod), '-replace=golang.org/x/net=' + str(copy))
    src = (h2 / 'transport.go').read_text()
    src = replace(src, 'go cc.readLoop()', 'nfObserve(cc); NFReaders.Add(1); go cc.readLoop()')
    src = replace(src, 'defer rl.cleanup()', 'defer NFReaders.Add(-1); defer rl.cleanup()')
    src = replace(src, 'func (cc *ClientConn) healthCheck() {', 'func (cc *ClientConn) healthCheck() { NFHealthFired.Add(1)')
    call = 't = time.AfterFunc(readIdleTimeout, cc.healthCheck)'
    src = replace(src, call, 'NFHealthScheduled.Add(1); ' + call +
                  ('; defer t.Stop()' if variant in ('stop-health', 'both') else ''))
    call = 'cc.idleTimer = time.AfterFunc(unusedWaitTime-idleTime, func() {'
    src = replace(src, call, 'NFPoolScheduled.Add(1); ' + call + ' NFPoolFired.Add(1)')
    if variant in ('no-pool', 'both'):
        src = replace(src, 'if atomic.LoadUint32(&cc.atomicReused) == 0 && idleTime', 'if false && atomic.LoadUint32(&cc.atomicReused) == 0 && idleTime')
    inject(h2 / 'transport.go', src)
    overlay[str(h2 / 'nf_probe.go')] = str(here / 'probe.go')
    extra = ['-modfile', str(mod)]
    overlay[str(test)] = str(here / 'measure_test.go')
path = masque / 'client_h2.go'
if variant == 'after':
    src = path.read_text()
else:
    src = cmd('git', 'show', base + ':source/sing-box/transport/masque/client_h2.go')
    for p in masque.glob('nf_h2_health*.go'):
        overlay[str(p)] = ''
inject(path, src if plain else replace(src, 'if tlsConn.ConnectionState().NegotiatedProtocol', 'http2.NFObserveTLS(tlsConn)\n if tlsConn.ConnectionState().NegotiatedProtocol'))
manifest = dest / 'overlay.json'
manifest.write_text(json.dumps({'Replace': overlay}))
sp.run(['go', 'test', '-c', '-mod=readonly', '-tags', tags, '-ldflags',
        (box / 'release/LDFLAGS').read_text().strip(), '-overlay', str(manifest),
        *extra, '-o', str(dest / 'measure.test'), './transport/masque'], cwd=box, check=True)
