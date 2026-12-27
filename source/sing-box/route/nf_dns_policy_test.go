package route

import (
	"strings"
	"testing"
)

func TestNFWindowsDNSPolicyAdmission(t *testing.T) {
	physical := strings.Repeat("1", 64)
	sample := `{"version":1,"interfaces":2,"effectiveRules":0,"digest":"` + strings.Repeat("a", 64) + `"}`
	scope := nfDNSPolicyScope(physical, []byte(sample))
	if scope == "" || scope == physical {
		t.Fatal("empty effective NRPT must create a new scoped identity")
	}
	for name, raw := range map[string]string{
		"namespace-rule":       strings.Replace(sample, "Rules\":0", "Rules\":1", 1),
		"provider-unavailable": "",
		"missing-effective":    strings.Replace(sample, "effectiveRules", "configuredRules", 1),
		"unknown":              strings.Replace(sample, "Rules\":0", "Rules\":null", 1),
		"incomplete":           strings.Replace(sample, "interfaces\":2", "interfaces\":0", 1),
		"invalid":              sample + "warning",
	} {
		t.Run(name, func(t *testing.T) {
			if nfDNSPolicyScope(physical, []byte(raw)) != "" {
				t.Fatal("unsafe policy admitted")
			}
		})
	}
	if nfDNSPolicyScope("", []byte(sample)) != "" {
		t.Fatal("unknown physical state admitted")
	}
	for _, next := range []string{nfDNSPolicyScope(strings.Repeat("2", 64), []byte(sample)), nfDNSPolicyScope(physical, []byte(strings.Replace(sample, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)))} {
		if next == "" || next == scope {
			t.Fatal("policy or adapter change reused scope")
		}
	}
}
