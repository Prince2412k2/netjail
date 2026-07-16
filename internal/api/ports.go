package api

// AllowSet is the firewall's allow-set as seen by the DNS proxy: when a resolved name
// is allowlisted, the proxy grants each resolved IP by calling Add. Implemented by the
// firewall subsystem; consumed by the DNS proxy. ttlSeconds is the DNS record TTL so
// the firewall can expire stale grants (pass 0 for "no expiry / setup-time IP entry").
type AllowSet interface {
	Add(runID string, ip string, ttlSeconds int) error
}

// Matcher decides whether a DNS-queried name is permitted by a run's policy. It only
// concerns Domain/Wildcard entries; IP/CIDR entries are applied directly to the
// AllowSet at setup and are not names. Implemented by the policy subsystem.
type Matcher interface {
	Matches(name string) bool
}

// EventSink receives connection and DNS events for logging. Implementations must be
// safe for concurrent use — events arrive from multiple goroutines. Implemented by the
// logging subsystem (JSONL file, terminal printer, and a fan-out multi-sink).
type EventSink interface {
	Conn(ConnEvent)
	DNS(DNSEvent)
}
