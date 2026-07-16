package api

// EntryKind classifies a single allowlist entry.
type EntryKind int

const (
	// EntryIP is a literal IPv4 address, e.g. "160.79.104.10".
	EntryIP EntryKind = iota
	// EntryCIDR is an IPv4 CIDR block, e.g. "10.0.0.0/8".
	EntryCIDR
	// EntryDomain is an exact domain name, e.g. "api.anthropic.com".
	EntryDomain
	// EntryWildcard is a leading-wildcard domain, e.g. "*.githubusercontent.com".
	EntryWildcard
)

// AllowEntry is one parsed, classified allowlist entry. Raw preserves the original
// user-supplied text (for logging and round-tripping); Kind drives how it is applied:
// IP/CIDR entries go straight into the firewall allow-set at setup, while Domain and
// Wildcard entries are resolved to IPs by the DNS proxy at query time.
type AllowEntry struct {
	Raw  string
	Kind EntryKind
}

// Logging toggles which event streams are recorded for a run.
type Logging struct {
	DNS         bool
	Connections bool
}

// Policy is a fully-parsed, validated allowlist plus its logging options. It is the
// unit produced from --allow flags and/or a --policy YAML file (merged as a union).
type Policy struct {
	Allow   []AllowEntry
	Logging Logging
}
