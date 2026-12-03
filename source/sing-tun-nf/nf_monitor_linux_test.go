package tun

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestNieFiggerAndroidRuleGroups(t *testing.T) {
	base := uint32(netlinkGroups)
	rules := uint32(1<<(unix.RTNLGRP_IPV4_RULE-1) | 1<<(unix.RTNLGRP_IPV6_RULE-1))
	if got := nfNetworkMonitorGroups("linux"); got != base {
		t.Fatalf("non-Android groups changed: %#x != %#x", got, base)
	}
	if got := nfNetworkMonitorGroups("android"); got != base|rules || got&rules != rules {
		t.Fatalf("Android groups: %#x, expected %#x", got, base|rules)
	}
	// RTNLGRP values are group numbers, not multicast bit masks.
	if rules != 0x40080 {
		t.Fatalf("unexpected IPv4/IPv6 rule mask: %#x", rules)
	}
}
