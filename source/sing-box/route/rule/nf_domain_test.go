package rule

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/domain"
)

// Compare against the pinned matcher, including metadata precedence and
// the different meanings of a bare domain, leading dot and terminal dot.
func TestNFS60DomainEquivalence(t *testing.T) {
	cases := []struct{ exact, suffix []string }{
		{[]string{"edge.test"}, nil}, {[]string{"EDGE.test"}, nil}, {[]string{"test."}, nil},
		{[]string{"москва.рф"}, nil}, {[]string{"xn--80adxhks.xn--p1ai"}, nil},
		{[]string{"edge.test", "node.test"}, nil}, {[]string{"edge.test"}, []string{".other.test"}},
		{nil, []string{"edge.test"}}, {nil, []string{".edge.test"}}, {[]string{"a\rb.test"}, nil},
	}
	for i := range 256 {
		cases = append(cases, struct{ exact, suffix []string }{[]string{fmt.Sprintf("n%d.test", i)}, nil})
	}
	for _, tc := range cases {
		r, err := NewDomainItem(tc.exact, tc.suffix)
		if err != nil {
			t.Fatal(err)
		}
		if len(tc.exact) == 1 && len(tc.suffix) == 0 && r.String() != "domain="+tc.exact[0] {
			t.Fatal(r.String())
		}
		ref := NewRawDomainItem(domain.NewMatcher(tc.exact, tc.suffix, false))
		hosts := []string{"", "test", "test.", "edge.test", "EDGE.TEST", "s.edge.test", "edge.test.", "n9.test", "s.other.test", "МОСКВА.РФ"}
		for _, name := range tc.exact {
			hosts = append(hosts, name, strings.ToUpper(name), "pre."+name, name+".")
		}
		for _, host := range hosts {
			for _, sniff := range []string{"", host, "unrelated.test"} {
				var m adapter.InboundContext
				m.Destination.Fqdn, m.Domain = host, sniff
				if r.Match(&m) != ref.Match(&m) {
					t.Fatalf("%s host=%q sniff=%q", r, host, sniff)
				}
			}
		}
	}
}
