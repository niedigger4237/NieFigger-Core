package tor

import (
	"bufio"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/cretz/bine/control"
	"github.com/sagernet/sing-box/common/proxybridge"
	"github.com/sagernet/sing-box/log"
)

type nfTrace struct {
	log.ContextLogger
	text string
}

func (l *nfTrace) Trace(a ...any) { l.text += fmt.Sprint(a...) }

func TestNFS64BridgeCredentials(t *testing.T) {
	l := &nfTrace{ContextLogger: log.NewNOPFactory().Logger()}
	bridge, err := proxybridge.New(t.Context(), l, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = bridge.Start(); err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	sent := make(chan bool, 1)
	go func() {
		r := bufio.NewReader(peer)
		if _, err := r.ReadString('\n'); err != nil {
			sent <- false
			return
		}
		_, _ = peer.Write([]byte("250 OK\r\n"))
		line, err := r.ReadString('\n')
		sent <- err == nil && strings.Contains(line, bridge.Username()) && strings.Contains(line, bridge.Password())
		_, _ = peer.Write([]byte("551 test stop\r\n"))
	}()
	out := Outbound{logger: l, proxy: bridge}
	if err = out.configure(control.NewConn(textproto.NewConn(client)), make(chan control.Event, 1)); err == nil || !<-sent {
		t.Fatal("expected credentials only on local control channel")
	}
	if strings.Contains(l.text, bridge.Username()) || strings.Contains(l.text, bridge.Password()) {
		t.Fatal("proxy credentials in trace")
	}
}
