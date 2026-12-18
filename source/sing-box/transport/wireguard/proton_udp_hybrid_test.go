//go:build linux && (!android || s13)

package wireguard

import (
	"bytes"
	"crypto/sha256"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestS13HybridDatagrams(t *testing.T) {
	for _, strategy := range s13Candidates {
		t.Run(strategy,func(t *testing.T) {
			m,_ := s13ModulesFor(strategy)
			o := option.ProtonUDPByeDPIOptions{Strategy:strategy}
			if m.junk { o.JC,o.JMin,o.JMax = 2,19,19 }
			if err := s13ValidateHybrid(o); err != nil { t.Fatal(err) }
			b := newByeDPIBind(nil,strategy)
			b.hybrid.options=o
			defer b.Close()
			for _, listen := range []string{"127.0.0.1:0","[::1]:0"} {
				u,err := net.ListenPacket("udp",listen)
				if err != nil { t.Fatal(err) }
				func() {
					defer u.Close()
					_,port,err := b.Open(0)
					if err != nil { t.Fatal(err) }
					defer b.Close()
					dst,err := b.ParseEndpoint(u.LocalAddr().String())
					if err != nil { t.Fatal(err) }
					if err = u.SetDeadline(time.Now().Add(2*time.Second));err != nil { t.Fatal(err) }
					original:=make([]byte,148)
					original[0],original[147]=1,99
					packet:=append([]byte{99,98},original...)
					read:=func() []byte {
						buf:=make([]byte,2048)
						n,from,err:=u.ReadFrom(buf)
						if err != nil { t.Fatal(err) }
						if from.(*net.UDPAddr).Port!=int(port) { t.Fatal("source port changed") }
						return buf[:n]
					}
					if err=b.Send([][]byte{packet},dst,2);err!=nil { t.Fatal(err) }
					if m.fake && !bytes.Equal(read(),make([]byte,64)) { t.Fatal("fake mismatch") }
					if m.l1 { p:=read(); if len(p)<1200 || p[0]&0xc0!=0xc0 { t.Fatal("invalid generated L1") } }
					if m.junk { for range 2 { if len(read())!=19 { t.Fatal("junk bounds") } } }
					if !bytes.Equal(read(),original) { t.Fatal("WireGuard payload changed") }
					if err=b.Send([][]byte{packet},dst,2);err!=nil { t.Fatal(err) }
					if !bytes.Equal(read(),original) { t.Fatal("manual strategy repeated prelude") }
				}()
			}
		})
	}
}

func TestS13HybridValidation(t *testing.T) {
	for _,o:=range []option.ProtonUDPByeDPIOptions{
		{Strategy:"adaptive"}, {Strategy:"baseline",Adaptive:true},
		{Strategy:"junk_only",JC:17,JMin:1,JMax:2},
		{Strategy:"junk_only",JC:1,JMin:100,JMax:20},
		{Strategy:"fake_once",JC:1,JMin:1,JMax:2},
		{Strategy:"l1_only",L1Domain:"invalid domain"},
		{Strategy:"baseline",L1Domain:"example.com"},
	} { if s13ValidateHybrid(o)==nil { t.Fatal("invalid configuration accepted",o.Strategy) } }
}

func TestS13AdaptiveBudgetAndCache(t *testing.T) {
	key:=sha256.Sum256([]byte(t.Name()))
	now:=time.Now()
	s:=s13HybridState{options:option.ProtonUDPByeDPIOptions{Strategy:"adaptive",Adaptive:true}}
	for i,want:=range s13Candidates {
		got,emit:=s.choose(key,now.Add(time.Duration(i)*5*time.Second),false)
		if got!=want || !emit { t.Fatalf("trial %d: %s %t",i,got,emit) }
	}
	if got,emit:=s.choose(key,now.Add(40*time.Second),false); got!="baseline" || emit { t.Fatal("budget exceeded") }
	s13HintPut(key,4,now)
	s=s13HybridState{options:s.options}
	if got,emit:=s.choose(key,now.Add(time.Second),true);got!="hybrid" || !emit { t.Fatal("hint not reused") }
	if got,_:=s.choose(sha256.Sum256([]byte("different network")),now.Add(2*time.Second),true);got!="baseline" { t.Fatal("network scope leaked") }
	if got:=s13HintGet(key,now.Add(11*time.Minute));got!=0 { t.Fatal("expired hint returned") }
}
