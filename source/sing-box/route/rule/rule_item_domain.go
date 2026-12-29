package rule

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/domain"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ RuleItem = (*DomainItem)(nil)

type DomainItem struct {
	matcher *domain.Matcher
	// Literal when matcher is nil, otherwise the display text of the matcher.
	label string
}

func NewDomainItem(domains []string, domainSuffixes []string) (*DomainItem, error) {
	if slices.Contains(domains, "") {
		return nil, E.New("domain: empty item is not allowed")
	}
	if slices.Contains(domainSuffixes, "") {
		return nil, E.New("domain_suffix: empty item is not allowed")
	}
	// A singleton needs no reversed trie. Keep the matcher for its
	// reserved prefix/root labels and for all suffix and binary rules.
	if len(domains) == 1 && len(domainSuffixes) == 0 && utf8.ValidString(domains[0]) && !strings.ContainsAny(domains[0], "\r\n") {
		return &DomainItem{label: domains[0]}, nil
	}
	var description string
	if dLen := len(domains); dLen > 0 {
		if dLen == 1 {
			description = "domain=" + domains[0]
		} else if dLen > 3 {
			description = "domain=[" + strings.Join(domains[:3], " ") + "...]"
		} else {
			description = "domain=[" + strings.Join(domains, " ") + "]"
		}
	}
	if dsLen := len(domainSuffixes); dsLen > 0 {
		if len(description) > 0 {
			description += " "
		}
		if dsLen == 1 {
			description += "domain_suffix=" + domainSuffixes[0]
		} else if dsLen > 3 {
			description += "domain_suffix=[" + strings.Join(domainSuffixes[:3], " ") + "...]"
		} else {
			description += "domain_suffix=[" + strings.Join(domainSuffixes, " ") + "]"
		}
	}
	return &DomainItem{matcher: domain.NewMatcher(domains, domainSuffixes, false), label: description}, nil
}

func NewRawDomainItem(matcher *domain.Matcher) *DomainItem {
	return &DomainItem{
		matcher: matcher,
		label:   "domain/domain_suffix=<binary>",
	}
}

func (r *DomainItem) Match(metadata *adapter.InboundContext) bool {
	var domainHost string
	if metadata.Domain != "" {
		domainHost = metadata.Domain
	} else {
		domainHost = metadata.Destination.Fqdn
	}
	if domainHost == "" {
		return false
	}
	domainHost = strings.ToLower(domainHost)
	if r.matcher == nil {
		return domainHost == r.label
	}
	return r.matcher.Match(domainHost)
}

func (r *DomainItem) String() string {
	if r.matcher == nil {
		return "domain=" + r.label
	}
	return r.label
}
