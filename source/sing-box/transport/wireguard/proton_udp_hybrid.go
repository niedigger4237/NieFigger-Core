package wireguard

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/wireguard-go/conn"
)

type s13Modules struct { fake, l1, junk bool }

func s13ModulesFor(strategy string) (s13Modules, bool) {
	switch strategy {
	case "baseline": return s13Modules{}, true
	case "fake_once": return s13Modules{fake:true}, true
	case "l1_only": return s13Modules{l1:true}, true
	case "junk_only": return s13Modules{junk:true}, true
	case "hybrid": return s13Modules{fake:true,l1:true}, true
	case "hybrid_full": return s13Modules{fake:true,l1:true,junk:true}, true
	case "fake_junk": return s13Modules{fake:true,junk:true}, true
	case "l1_junk": return s13Modules{l1:true,junk:true}, true
	default: return s13Modules{}, false
	}
}

var s13Candidates = [...]string{"baseline", "fake_once", "l1_only", "junk_only", "hybrid", "hybrid_full", "fake_junk", "l1_junk"}

func s13ValidateHybrid(o option.ProtonUDPByeDPIOptions) error {
	m, ok := s13ModulesFor(o.Strategy)
	if o.Strategy == "adaptive" {
		ok, m.l1, m.junk = true,true,true
	}
	if !ok || o.Adaptive != (o.Strategy == "adaptive") {
		return errors.New("byedpi: invalid strategy/adaptive pair")
	}
	if m.l1 {
		if _, err := nfAWGDNSName(s13Domain(o)); err != nil { return err }
	} else if o.L1Domain != "" { return errors.New("byedpi: L1 domain requires L1") }
	if m.junk {
		jc, min, max := s13Junk(o)
		if jc < 1 || jc > 16 || min < 1 || max < min || max > 1200 {
			return errors.New("byedpi: junk requires jc 1..16 and 1 <= jmin <= jmax <= 1200")
		}
	} else if o.JC != 0 || o.JMin != 0 || o.JMax != 0 { return errors.New("byedpi: junk settings require junk") }
	return nil
}

func s13Domain(o option.ProtonUDPByeDPIOptions) string {
	if o.L1Domain == "" { return "example.com" }
	return o.L1Domain
}

func s13Junk(o option.ProtonUDPByeDPIOptions) (int,int,int) {
	if o.JC == 0 && o.JMin == 0 && o.JMax == 0 { return 3,32,128 }
	return o.JC,o.JMin,o.JMax
}

type s13Hint struct { candidate int; expires time.Time }
var s13Hints = struct {
	sync.Mutex
	m map[[32]byte]s13Hint
}{m: make(map[[32]byte]s13Hint)}

func s13HintGet(key [32]byte, now time.Time) int {
	if key == ([32]byte{}) { return 0 }
	s13Hints.Lock()
	defer s13Hints.Unlock()
	h, ok := s13Hints.m[key]
	if ok && now.Before(h.expires) { return h.candidate }
	delete(s13Hints.m,key)
	return 0
}
func s13HintPut(key [32]byte, candidate int, now time.Time) {
	if key == ([32]byte{}) { return }
	s13Hints.Lock()
	defer s13Hints.Unlock()
	for k,v := range s13Hints.m { if !now.Before(v.expires) { delete(s13Hints.m,k) } }
	if len(s13Hints.m) >= 64 {
		for k := range s13Hints.m { delete(s13Hints.m,k); break }
	}
	s13Hints.m[key] = s13Hint{candidate, now.Add(10*time.Minute)}
}

// State survives the owner's socket rebind, never starts an independent timer.
type s13HybridState struct {
	options option.ProtonUDPByeDPIOptions
	peer string
	scope [32]byte
	initialized bool
	candidate, trials int
	active string
	lastAttempt time.Time
}

func (s *s13HybridState) choose(scope [32]byte, now time.Time, reopened bool) (string,bool) {
	if !s.options.Adaptive { return s.options.Strategy,reopened }
	if !s.initialized || scope != s.scope {
		s.scope, s.initialized = scope,true
		s.candidate, s.trials = s13HintGet(scope,now),0
		s.lastAttempt = time.Time{}
	}
	if !s.lastAttempt.IsZero() && now.Sub(s.lastAttempt) < 4*time.Second {
		return s13Candidates[s.candidate],false
	}
	if s.trials >= len(s13Candidates) {
		// Bounded trial budget; allow a later normal retry without sending
		// extra packets and restart the trials only after cooldown.
		if now.Sub(s.lastAttempt) < time.Minute { return "baseline",false }
		s.trials = 0
		s.candidate = s13HintGet(scope,now)
	}
	if s.trials > 0 { s.candidate = (s.candidate+1)%len(s13Candidates) }
	s.trials++
	s.lastAttempt = now
	return s13Candidates[s.candidate],true
}

func (b *ProtonUDPByeDPIBind) hybridPrelude(ep conn.Endpoint) error {
	s := &b.hybrid
	if !s.options.Adaptive && !b.armed { return nil }
	dst, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil { return err }
	var scope [32]byte
	if s.options.Adaptive {
		if netID := b.s13NetworkID(dst.Addr().Is6()); netID != "" {
			jc,min,max := s13Junk(s.options)
			scope = sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%d|%d|%d",netID,dst,s.peer,s13Domain(s.options),jc,min,max)))
		}
	}
	strategy, emit := s.choose(scope,time.Now(),b.armed)
	s.active = strategy
	if !emit { return nil }
	m, ok := s13ModulesFor(strategy)
	if !ok { return errors.New("byedpi: invalid strategy") }
	// Generate before writing. The WireGuard initiation is always sent
	// unchanged by the caller through the exact same native bind.
	var packets [][]byte
	if m.l1 {
		packet, err := nfQUICProfilePacket(s13Domain(s.options),"")
		if err != nil { return err }
		packets = append(packets,packet)
	}
	if m.junk {
		jc,min,max := s13Junk(s.options)
		for i:=0;i<jc;i++ {
			n,err := rand.Int(rand.Reader,big.NewInt(int64(max-min+1)))
			if err != nil { return err }
			p := make([]byte,min+int(n.Int64()))
			if _,err = rand.Read(p); err != nil { return err }
			packets=append(packets,p)
		}
	}
	if m.fake {
		raw,err := b.StdNetBind.S13SocketRawConn(dst.Addr().Is6())
		if err != nil { return err }
		if err = sendByeDPIPrelude(raw,dst); err != nil { return err }
		b.report("fake_once prelude sent")
	}
	for _,p := range packets {
		if err := b.StdNetBind.Send([][]byte{p},ep,0); err != nil { return err }
	}
	b.armed = false
	b.report("hybrid candidate="+strategy)
	return nil
}

func (b *ProtonUDPByeDPIBind) hybridAuthenticated() {
	if !b.hybrid.options.Adaptive { return }
	b.mu.Lock()
	defer b.mu.Unlock()
	s := &b.hybrid
	if g:=b.generation.Load(); g!=nil && g.matched.Load() {
		for i, name := range s13Candidates {
			if name == s.active {
				s.candidate = i
				s13HintPut(s.scope,i,time.Now())
				if s.scope != ([32]byte{}) { b.report("adaptive authenticated hint stored") }
				break
			}
		}
	}
	s.trials=0
	s.lastAttempt=time.Time{}
}

func (b *ProtonUDPByeDPIBind) hybridExpired() {
	// Retry selection is driven by genuine WireGuard initiations, not
	// unauthenticated UDP or a competing recovery coordinator.
}
