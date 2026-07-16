package api

// Action is the enforcement decision recorded for a connection attempt.
const (
	ActionAllow = "allow"
	ActionBlock = "block"
)

// ConnEvent is the record for a single outbound connection attempt. The five core
// fields (time, domain, ip, port, action) form the enforcement decision record
// (FR-012). SNI/ALPN are best-effort visibility context (FR-012a) and never influence
// the decision; either may be empty when not captured.
type ConnEvent struct {
	TimeUnixNano int64
	Domain       string // hostname from the DNS proxy's per-run IP->domain map; "" if unknown
	SNI          string // TLS ClientHello server name; "" if not captured
	ALPN         string // negotiated/offered ALPN protocol; "" if none/unknown
	IP           string
	Port         int
	Action       string // ActionAllow | ActionBlock
	RunID        string
}

// DNSEvent is the record for a single DNS lookup seen by the proxy (FR-011). Err is
// non-empty when the upstream lookup failed.
type DNSEvent struct {
	TimeUnixNano int64
	Domain       string
	IPs          []string
	Err          string
	RunID        string
}
