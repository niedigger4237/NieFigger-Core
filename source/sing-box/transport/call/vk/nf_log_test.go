package vk

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
)

type nfInfo struct {
	log.ContextLogger
	text string
}

func (l *nfInfo) Info(args ...any) { l.text += fmt.Sprint(args...) }

func TestNFS64JoinLog(t *testing.T) {
	l := &nfInfo{ContextLogger: log.NewNOPFactory().Logger()}
	// A nil dialer returns a local error before any connection attempt.
	for _, input := range []string{"join-marker", "join-marker/"} {
		_, err := JoinExistingCall(nil, "", input, VKConfig{AppID: "fixture", APIVersion: "1"}, l)
		if err == nil {
			t.Fatal("unexpected join without a dialer")
		}
		if strings.Contains(err.Error(), "join-marker") || strings.Contains(l.text, "join-marker") {
			t.Fatal("join token in diagnostics")
		}
	}
}
