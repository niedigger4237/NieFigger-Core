// Package nfdnsscope binds optional ROOT disk DNS caching to loaded rules.
package nfdnsscope

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"sort"
	"strconv"
	"sync"
)

const MaxRuleBytes int64 = 64 << 20

// ContentDigest hashes the actual parser input without buffering it. Oversized
// rule sets remain usable by the router, but are not admitted to disk caching.
type ContentDigest struct {
	hash hash.Hash
	size int64
}

func NewContentDigest() *ContentDigest {
	return &ContentDigest{hash: sha256.New()}
}

func (d *ContentDigest) Write(p []byte) (int, error) {
	if d.size <= MaxRuleBytes {
		d.size += int64(len(p))
		if d.size <= MaxRuleBytes {
			_, _ = d.hash.Write(p)
		}
	}
	return len(p), nil
}

type RuleScope struct {
	mu sync.RWMutex
	base string
	scope string
	expected map[string]bool
	loaded map[string]string
	remaining int64
	disabled bool
}

func NewRuleScope(base string, tags []string) *RuleScope {
	s := &RuleScope{base: base, expected: make(map[string]bool), loaded: make(map[string]string), remaining: MaxRuleBytes}
	if len(tags) == 0 {
		s.scope = base
	}
	for _, tag := range tags {
		if _, exists := s.expected[tag]; exists || tag == "" {
			s.disabled = true
		}
		s.expected[tag] = false
	}
	return s
}

// Begin must run before any new rule content becomes visible. A second
// load permanently invalidates the scope until the next core start; this
// avoids accepting requests which began under the previous rule generation.
func (s *RuleScope) Begin(tag string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disabled {
		return false
	}
	started, expected := s.expected[tag]
	if !expected || started {
		s.disabled = true
		s.scope = ""
		return false
	}
	s.expected[tag] = true
	return true
}

func (s *RuleScope) Commit(tag string, digest *ContentDigest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disabled {
		return
	}
	if !s.expected[tag] || s.loaded[tag] != "" || digest == nil ||
		digest.size <= 0 || digest.size > s.remaining {
		s.disabled = true
		s.scope = ""
		return
	}
	s.remaining -= digest.size
	s.loaded[tag] = hex.EncodeToString(digest.hash.Sum(nil))
	if len(s.loaded) != len(s.expected) {
		return
	}
	tags := make([]string, 0, len(s.loaded))
	for key := range s.loaded {
		tags = append(tags, key)
	}
	sort.Strings(tags)
	h := sha256.New()
	h.Write([]byte("nf-root-dns-loaded-rules-v1\x00" + s.base))
	for _, key := range tags {
		h.Write([]byte(strconv.Itoa(len(key)) + ":" + key + s.loaded[key]))
	}
	s.scope = hex.EncodeToString(h.Sum(nil))
}

func (s *RuleScope) Scope() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.disabled {
		return ""
	}
	return s.scope
}
