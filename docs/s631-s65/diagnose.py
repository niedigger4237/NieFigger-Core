"""Generate a Go overlay from the pre-fix experiment without touching tracked files.
Run from source/sing-box with a dedicated, empty output directory.
"""
import json
import subprocess
import sys
from pathlib import Path
s=Path(sys.argv[1]).resolve()
s.mkdir(parents=True,exist_ok=True)
assert not any(s.iterdir())
p=Path('transport/masque').resolve()
o={}
for name in ['nf_h2_health.go','nf_h2_health_test.go','nf_release_race_test.go']:
 q=s/name; r=subprocess.check_output(['git','show','2eb7efc89b2a82715233002d1d352a6360e28775:source/sing-box/transport/masque/'+name],text=True)
 if name.endswith('_test.go'):
  r=r.replace('t.Fatalf("retained %d closed sockets','nfRetained(d.sockets)\n\t\t\t\t\tt.Fatalf("retained %d closed sockets')
 else:
  r=r.replace('"context"','"fmt"\n "weak"\n "context"').replace('c.timer = time.AfterFunc(h2ReadIdle, c.check)','c.timer = time.AfterFunc(h2ReadIdle, c.check)\n nfObserve(c,cc,c.timer)')
  r += """
type nfLink struct { h weak.Pointer[h2HealthConn]; cc weak.Pointer[http2.ClientConn]; timer weak.Pointer[time.Timer] }
var nfProbes sync.Map
func nfObserve(c *h2HealthConn,cc *http2.ClientConn,timer *time.Timer) {
 if raw,ok:=c.Conn.NetConn().(*net.TCPConn);ok {
  nfProbes.Store(weak.Make(raw),nfLink{weak.Make(c),weak.Make(cc),weak.Make(timer)})
 }
}
func nfRetained(sockets []weak.Pointer[net.TCPConn]){
 for index,k:=range sockets{
  if k.Value()==nil{continue}
  a,ok:=nfProbes.Load(k)
  if !ok{fmt.Println("NFdiag unknown",index);continue}
  v:=a.(nfLink)
  state:="gone"
  if h:=v.h.Value();h!=nil{
   h.mu.Lock()
   state=fmt.Sprintf("closed=%v check=%v owner=%v timerField=%v",h.closed,h.cancel!=nil,h.cc!=nil,h.timer!=nil)
   h.mu.Unlock()
  }
  fmt.Printf("NFdiag %d %s ccAlive=%v timerAlive=%v\\n",index,state,v.cc.Value()!=nil,v.timer.Value()!=nil)
 }
}
"""
 q.write_text(r)
 o[str(p/name)]=str(q)
(s/'diag.json').write_text(json.dumps({'Replace':o}))
