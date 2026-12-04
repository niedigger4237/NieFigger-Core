package nfdnsscope

import (
	"strings"
	"testing"
)

func load(t *testing.T, s *RuleScope, tag, content string) {
	t.Helper()
	if !s.Begin(tag) {
		t.Fatal("initial rule load rejected")
	}
	digest := NewContentDigest()
	_, _ = digest.Write([]byte(content))
	s.Commit(tag, digest)
}

func TestLoadedRuleScope(t *testing.T) {
	base := strings.Repeat("a", 64)
	a := NewRuleScope(base, []string{"geoip", "geosite"})
	load(t, a, "geoip", "first")
	if a.Scope() != "" {
		t.Fatal("partial startup admitted")
	}
	load(t, a, "geosite", "second")
	first := a.Scope()
	if len(first) != 64 {
		t.Fatal("complete startup not admitted")
	}
	b := NewRuleScope(base, []string{"geoip", "geosite"})
	load(t, b, "geosite", "second")
	load(t, b, "geoip", "first")
	if b.Scope() != first {
		t.Fatal("load order changed scope")
	}
	c := NewRuleScope(base, []string{"geoip", "geosite"})
	load(t, c, "geoip", "changed")
	load(t, c, "geosite", "second")
	if c.Scope() == first {
		t.Fatal("changed content shared scope")
	}
	if a.Begin("geoip") || a.Scope() != "" {
		t.Fatal("live reload retained disk scope")
	}
	a.Commit("geoip", NewContentDigest())
	if a.Scope() != "" {
		t.Fatal("late load restored invalidated scope")
	}
}

func TestRuleScopeRejectsIncompleteAndOversized(t *testing.T) {
	base := strings.Repeat("a", 64)
	s := NewRuleScope(base, []string{"one"})
	if !s.Begin("one") || s.Scope() != "" {
		t.Fatal("uncommitted rule set admitted")
	}
	d := NewContentDigest()
	d.size = MaxRuleBytes + 1
	s.Commit("one", d)
	if s.Scope() != "" {
		t.Fatal("oversized rule set admitted")
	}
	if NewRuleScope(base, []string{"one", "one"}).Scope() != "" {
		t.Fatal("duplicate tags admitted")
	}
	if NewRuleScope(base, nil).Scope() != base {
		t.Fatal("inline-only config changed scope")
	}
}
