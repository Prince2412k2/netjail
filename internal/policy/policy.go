// Package policy turns user-supplied allowlist input (--allow flags, --policy YAML
// files) into a validated api.Policy, and answers "is this name allowed" at DNS time
// via a Matcher. Pure logic: no root, no network.
package policy

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"

	"github.com/gateway/netjail/internal/api"
	"gopkg.in/yaml.v3"
)

// dottedQuadShape matches strings shaped like an IPv4 address (four dot-separated
// runs of digits) whether or not each run is a valid 0-255 octet. Used so that
// something like "999.1.1.1" is classified and rejected as a malformed IP rather
// than accepted as a syntactically valid domain.
var dottedQuadShape = regexp.MustCompile(`^[0-9]+(\.[0-9]+){3}$`)

// classify determines the EntryKind for a single raw allowlist entry, without
// validating it beyond what's needed to distinguish IP/CIDR from domain/wildcard.
func classify(raw string) api.EntryKind {
	if strings.Contains(raw, "/") {
		return api.EntryCIDR
	}
	if net.ParseIP(raw) != nil || dottedQuadShape.MatchString(raw) {
		return api.EntryIP
	}
	if strings.HasPrefix(raw, "*.") {
		return api.EntryWildcard
	}
	return api.EntryDomain
}

// Parse classifies each raw entry into an api.AllowEntry, rejecting anything that
// doesn't parse as an IP, CIDR, domain, or leading wildcard.
func Parse(entries []string) (api.Policy, error) {
	p := api.Policy{}
	for _, raw := range entries {
		entry := api.AllowEntry{Raw: raw, Kind: classify(raw)}
		if err := validateEntry(entry); err != nil {
			return api.Policy{}, err
		}
		p.Allow = append(p.Allow, entry)
	}
	return p, nil
}

// policyFile is the on-disk YAML shape for a --policy file.
type policyFile struct {
	Allow   []string `yaml:"allow"`
	Logging struct {
		DNS         bool `yaml:"dns"`
		Connections bool `yaml:"connections"`
	} `yaml:"logging"`
}

// LoadFile reads and parses a --policy YAML file (allow: list + logging: block) into
// a validated api.Policy.
func LoadFile(path string) (api.Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return api.Policy{}, fmt.Errorf("reading policy file %s: %w", path, err)
	}
	var pf policyFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return api.Policy{}, fmt.Errorf("parsing policy file %s: %w", path, err)
	}
	p, err := Parse(pf.Allow)
	if err != nil {
		return api.Policy{}, fmt.Errorf("policy file %s: %w", path, err)
	}
	p.Logging.DNS = pf.Logging.DNS
	p.Logging.Connections = pf.Logging.Connections
	return p, nil
}

// validateEntry checks a single classified entry, returning a specific error naming
// the offending entry if it is malformed.
func validateEntry(e api.AllowEntry) error {
	switch e.Kind {
	case api.EntryIP:
		if net.ParseIP(e.Raw) == nil {
			return fmt.Errorf("invalid allowlist entry %q: not a valid IP address", e.Raw)
		}
	case api.EntryCIDR:
		if _, _, err := net.ParseCIDR(e.Raw); err != nil {
			return fmt.Errorf("invalid allowlist entry %q: not a valid CIDR: %w", e.Raw, err)
		}
	case api.EntryWildcard:
		rest := strings.TrimPrefix(e.Raw, "*.")
		if rest == "" || strings.Contains(rest, "*") {
			return fmt.Errorf("invalid allowlist entry %q: wildcard must be a single leading label, e.g. *.example.com", e.Raw)
		}
		if !isValidDomain(rest) {
			return fmt.Errorf("invalid allowlist entry %q: invalid domain after wildcard", e.Raw)
		}
	case api.EntryDomain:
		if strings.Contains(e.Raw, "*") {
			return fmt.Errorf("invalid allowlist entry %q: wildcard must be leading only, e.g. *.example.com", e.Raw)
		}
		if !isValidDomain(e.Raw) {
			return fmt.Errorf("invalid allowlist entry %q: not a valid domain", e.Raw)
		}
	default:
		return fmt.Errorf("invalid allowlist entry %q: unknown kind", e.Raw)
	}
	return nil
}

// isValidDomain does a basic syntactic check: non-empty labels of letters, digits,
// and hyphens (no leading/trailing hyphen), at least two labels, no empty labels.
func isValidDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !isValidLabel(l) {
			return false
		}
	}
	return true
}

func isValidLabel(l string) bool {
	if l == "" || len(l) > 63 {
		return false
	}
	if l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-':
		default:
			return false
		}
	}
	return true
}

// Validate re-checks every entry in an already-built api.Policy, e.g. after loading
// from a file whose Allow list might have been constructed by hand rather than via
// Parse/LoadFile. Returns a specific error naming the offending entry.
func Validate(p api.Policy) error {
	for _, e := range p.Allow {
		if err := validateEntry(e); err != nil {
			return err
		}
	}
	return nil
}

// Merge unions the allowlists of multiple policies, deduplicating by raw entry text,
// and ORs their logging flags together.
func Merge(sets ...api.Policy) api.Policy {
	var out api.Policy
	seen := make(map[string]bool)
	for _, p := range sets {
		for _, e := range p.Allow {
			if seen[e.Raw] {
				continue
			}
			seen[e.Raw] = true
			out.Allow = append(out.Allow, e)
		}
		if p.Logging.DNS {
			out.Logging.DNS = true
		}
		if p.Logging.Connections {
			out.Logging.Connections = true
		}
	}
	return out
}

// matcher implements api.Matcher over a policy's Domain and Wildcard entries.
type matcher struct {
	exact     map[string]bool
	wildcards []string // suffixes without the leading "*.", e.g. "example.com"
}

// NewMatcher builds an api.Matcher from a policy's Domain and Wildcard entries.
// IP/CIDR entries are not names and are ignored.
func NewMatcher(p api.Policy) api.Matcher {
	m := &matcher{exact: make(map[string]bool)}
	for _, e := range p.Allow {
		switch e.Kind {
		case api.EntryDomain:
			m.exact[strings.ToLower(e.Raw)] = true
		case api.EntryWildcard:
			m.wildcards = append(m.wildcards, strings.ToLower(strings.TrimPrefix(e.Raw, "*.")))
		}
	}
	return m
}

// Matches reports whether name equals an exact domain entry or falls under a leading
// wildcard (e.g. "*.x.com" matches "a.x.com" and "a.b.x.com" but not apex "x.com").
// DNS queries commonly arrive as fully-qualified names with a trailing dot
// ("api.anthropic.com."); that dot is stripped so such names still match.
func (m *matcher) Matches(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if m.exact[name] {
		return true
	}
	for _, suffix := range m.wildcards {
		if strings.HasSuffix(name, "."+suffix) {
			return true
		}
	}
	return false
}
