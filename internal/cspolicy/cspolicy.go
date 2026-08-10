// Package cspolicy is the allowlist for the netns containment backend: which
// host:port pairs a sandboxed process may reach, and which paths are refused on
// hosts that are otherwise allowed.
//
// It is deliberately separate from internal/policy, which serves the older cgroup
// backend and answers a different question (does this DNS name resolve to an IP we
// should allow). This one is host- and path-granular and never deals in addresses.
//
// The package is pure: no I/O, no root, no clock. Loading and watching live in the
// caller, so that the matching rules can be tested exhaustively without a
// filesystem.
//
// The single most important property is that every path out of Decide that is not
// an explicit allowlist hit returns a denial. There is no default-allow branch and
// no way to construct a Policy that permits something the file did not name.
package cspolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Reason explains a decision. These are the values that appear in the event log,
// so they are part of the tool's interface and must stay stable.
type Reason string

const (
	ReasonAllowed             Reason = "allowed"
	ReasonHostNotWhitelisted  Reason = "host_not_whitelisted"
	ReasonBlockedPath         Reason = "blocked_path"
	ReasonPolicyUnavailable   Reason = "policy_unavailable"
	ReasonPolicyInvalid       Reason = "policy_invalid"
	ReasonProxyError          Reason = "proxy_error"
	ReasonUnsupportedProtocol Reason = "unsupported_protocol"
)

// Decision is the answer to "may this request proceed".
type Decision struct {
	Allow  bool
	Reason Reason
	// Tunnel marks a host that is allowed but must not be TLS-intercepted, so no
	// path rule can apply to it. Used for certificate-pinned services.
	Tunnel bool
}

func deny(r Reason) Decision { return Decision{Reason: r} }
func allow() Decision        { return Decision{Allow: true, Reason: ReasonAllowed} }
func tunnel() Decision       { return Decision{Allow: true, Reason: ReasonAllowed, Tunnel: true} }

// PathRule refuses a path prefix on one host.
//
// PathPrefix is a literal string prefix, not a path-segment prefix: a rule on
// "/api/event_logging" blocks "/api/event_logging/v2" and also
// "/api/event_loggingX". That is deliberate, because the two ways of being wrong
// are not equally bad. Blocking more than intended breaks a request visibly and
// gets the rule corrected; blocking less than intended lets data leave silently.
//
// The path is normalized before comparison (query and fragment removed,
// percent-escapes decoded, then cleaned), so traversal tricks such as
// "/api/event_logging/%2e%2e/event_logging/x" cannot slip past a rule.
type PathRule struct {
	Host       string `json:"host"`
	PathPrefix string `json:"path_prefix"`

	matcher hostMatcher
}

// file is the on-disk shape. Decoding rejects unknown fields, so a typo such as
// "whitelst" is a loud error rather than a silently empty allowlist.
type file struct {
	Version      int        `json:"version"`
	Whitelist    []string   `json:"whitelist"`
	BlockedPaths []PathRule `json:"blocked_paths"`
	NoIntercept  []string   `json:"no_intercept"`
}

// Policy is an immutable compiled allowlist. Never mutate one after Compile
// returns it; the proxy hands the same value to every concurrent request.
type Policy struct {
	// Version identifies the policy in logs and in cs status. It is a digest of
	// the source bytes, so an edit that changes nothing semantically still
	// produces a new version, and an identical file always produces the same one.
	Version string

	exact    map[string]bool // "host:port", lowercased
	wildcard []hostMatcher   // "*.example.com:443"
	tunnels  map[string]bool
	blocked  []PathRule
}

// hostMatcher matches one whitelist entry against a host:port.
type hostMatcher struct {
	suffix string // ".example.com" for a wildcard; "" for exact
	host   string // "example.com" for exact
	port   string // "" means any port, used only by blocked_paths hosts
}

func (m hostMatcher) matches(host, port string) bool {
	if m.port != "" && m.port != port {
		return false
	}
	if m.suffix != "" {
		// "*.example.com" covers a.example.com and a.b.example.com, but never the
		// apex example.com — that must be listed separately, so that allowing a
		// CDN's subdomains does not silently allow its apex.
		return strings.HasSuffix(host, m.suffix)
	}
	return host == m.host
}

// Load reads and compiles a policy. Any error means the caller must keep whatever
// policy it already had, or deny everything if it had none.
func Load(r io.Reader) (*Policy, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("cspolicy: reading: %w", err)
	}
	return Compile(raw)
}

// Compile validates and builds a Policy from JSON source.
func Compile(raw []byte) (*Policy, error) {
	var f file
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("cspolicy: parsing: %w", err)
	}
	if dec.More() {
		return nil, errors.New("cspolicy: trailing content after the policy object")
	}

	p := &Policy{
		exact:   make(map[string]bool),
		tunnels: make(map[string]bool),
		Version: digest(raw),
	}

	for _, entry := range f.Whitelist {
		m, key, err := parseEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("cspolicy: whitelist: %w", err)
		}
		if m.suffix != "" {
			p.wildcard = append(p.wildcard, m)
		} else {
			p.exact[key] = true
		}
	}

	for _, entry := range f.NoIntercept {
		m, key, err := parseEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("cspolicy: no_intercept: %w", err)
		}
		if m.suffix != "" {
			return nil, fmt.Errorf("cspolicy: no_intercept: %q must name an exact host, not a wildcard", entry)
		}
		// A tunnelled host is relayed without interception, so it must already be
		// allowed; permitting it here too would make no_intercept a second, easily
		// overlooked allowlist.
		if !p.exact[key] {
			return nil, fmt.Errorf("cspolicy: no_intercept: %q must also appear in the whitelist", entry)
		}
		p.tunnels[key] = true
	}

	for i, r := range f.BlockedPaths {
		if r.Host == "" {
			return nil, fmt.Errorf("cspolicy: blocked_paths[%d]: host is required", i)
		}
		if !strings.HasPrefix(r.PathPrefix, "/") {
			return nil, fmt.Errorf("cspolicy: blocked_paths[%d]: path_prefix %q must start with /", i, r.PathPrefix)
		}
		m, key, err := parseHostPattern(r.Host)
		if err != nil {
			return nil, fmt.Errorf("cspolicy: blocked_paths[%d]: %w", i, err)
		}
		// A path rule on a tunnelled host can never fire, because a tunnelled
		// connection is never decrypted. Silently accepting it would advertise
		// protection that does not exist.
		if p.tunnels[key+":443"] || p.tunnels[key+":80"] {
			return nil, fmt.Errorf("cspolicy: blocked_paths[%d]: %q is in no_intercept, so its paths cannot be inspected", i, r.Host)
		}
		r.matcher = m
		p.blocked = append(p.blocked, r)
	}

	return p, nil
}

// parseEntry parses a "host:port" whitelist entry.
func parseEntry(entry string) (hostMatcher, string, error) {
	if entry == "" {
		return hostMatcher{}, "", errors.New("empty entry")
	}
	host, port, err := net.SplitHostPort(entry)
	if err != nil {
		// The port is mandatory. Treating a bare host as "any port" would quietly
		// widen every entry someone forgot to qualify.
		return hostMatcher{}, "", fmt.Errorf("%q must be host:port, e.g. example.com:443", entry)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return hostMatcher{}, "", fmt.Errorf("%q: %q is not a port number", entry, port)
	}
	m, key, err := parseHostPattern(host)
	if err != nil {
		return hostMatcher{}, "", err
	}
	m.port = port
	return m, key + ":" + port, nil
}

// parseHostPattern parses a host, which may carry a leading "*." wildcard. It
// returns the matcher and a canonical key for map lookups.
func parseHostPattern(host string) (hostMatcher, string, error) {
	h := normalizeHost(host)
	if h == "" {
		return hostMatcher{}, "", errors.New("empty host")
	}
	if strings.HasPrefix(h, "*.") {
		rest := h[2:]
		if rest == "" || strings.Contains(rest, "*") {
			return hostMatcher{}, "", fmt.Errorf("%q: a wildcard must be a single leading label, e.g. *.example.com", host)
		}
		return hostMatcher{suffix: "." + rest}, "*." + rest, nil
	}
	if strings.Contains(h, "*") {
		return hostMatcher{}, "", fmt.Errorf("%q: a wildcard is only allowed as a leading %q", host, "*.")
	}
	return hostMatcher{host: h}, h, nil
}

// normalizeHost lowercases, strips a trailing root dot, and removes brackets from
// an IPv6 literal, so that "API.Example.COM." and "api.example.com" are one host.
func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

func digest(raw []byte) string {
	// FNV-1a. This identifies a policy revision in logs; it is not a security
	// boundary, so a short non-cryptographic digest is the right tool.
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for _, b := range raw {
		h ^= uint64(b)
		h *= prime64
	}
	return strconv.FormatUint(h, 16)
}

// CheckHost decides whether a connection to hostport may be made at all. It is the
// earliest possible decision point: for a denial, nothing is dialled upstream, no
// DNS lookup happens, and no SNI is leaked.
func (p *Policy) CheckHost(hostport string) Decision {
	if p == nil {
		return deny(ReasonPolicyUnavailable)
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return deny(ReasonUnsupportedProtocol)
	}
	host = normalizeHost(host)
	key := host + ":" + port

	if p.tunnels[key] {
		return tunnel()
	}
	if p.exact[key] {
		return allow()
	}
	for _, m := range p.wildcard {
		if m.matches(host, port) {
			return allow()
		}
	}
	return deny(ReasonHostNotWhitelisted)
}

// CheckPath decides whether a request may be forwarded, given that CheckHost has
// already allowed the connection. target is the raw request target as received.
func (p *Policy) CheckPath(host, target string) Decision {
	if p == nil {
		return deny(ReasonPolicyUnavailable)
	}
	clean, ok := NormalizePath(target)
	if !ok {
		return deny(ReasonUnsupportedProtocol)
	}
	h := normalizeHost(host)
	for _, r := range p.blocked {
		if r.matcher.matches(h, "") && strings.HasPrefix(clean, r.PathPrefix) {
			return deny(ReasonBlockedPath)
		}
	}
	return allow()
}

// NormalizePath reduces a request target to a comparable path.
//
// The query and fragment are removed first: they are never matched against and
// must never reach the logger. The result is then cleaned, so that
// "/api/event_logging/../../x" cannot slip past a rule on "/api/event_logging".
// A target that does not reduce to an absolute path is rejected rather than
// guessed at.
func NormalizePath(target string) (string, bool) {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if target == "" {
		return "", false
	}
	// An absolute-form target ("GET http://host/p") carries a scheme; take the
	// path after the authority so both request forms compare the same way.
	if i := strings.Index(target, "://"); i >= 0 {
		rest := target[i+3:]
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			return "/", true
		}
		target = rest[slash:]
	}
	if !strings.HasPrefix(target, "/") {
		return "", false
	}
	// Decode percent-escapes before cleaning so that %2e%2e is treated as "..".
	decoded := decodePercent(target)
	cleaned := path.Clean(decoded)
	if !strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

// decodePercent expands %XX escapes. It is intentionally lenient: a malformed
// escape is left as literal text rather than rejected, because the goal is to see
// through obfuscation, and anything that fails to decode cannot be hiding a "..".
func decodePercent(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := unhex(s[i+1]); ok1 {
				if lo, ok2 := unhex(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// Summary describes a policy for cs status. Returns zeroes for a nil policy, which
// is the deny-all state.
func (p *Policy) Summary() (hosts, paths int, version string) {
	if p == nil {
		return 0, 0, ""
	}
	return len(p.exact) + len(p.wildcard), len(p.blocked), p.Version
}

// BlockedPaths returns the compiled path rules, so `cs check` can verify a rule
// the operator actually wrote rather than one invented for the test.
func (p *Policy) BlockedPaths() []PathRule {
	if p == nil {
		return nil
	}
	return append([]PathRule{}, p.blocked...)
}

// FirstExactHost returns any exact whitelisted host:port, for `cs check` to use as
// a request that ought to succeed. Wildcards are skipped: there is no way to invent
// a concrete name for one that is certain to resolve.
func (p *Policy) FirstExactHost() (string, bool) {
	if p == nil {
		return "", false
	}
	for _, h := range p.Hosts() {
		if !strings.HasPrefix(h, "*") {
			return h, true
		}
	}
	return "", false
}

// Hosts lists the allowed entries, sorted, for cs status and diagnostics.
func (p *Policy) Hosts() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.exact)+len(p.wildcard))
	for k := range p.exact {
		out = append(out, k)
	}
	for _, m := range p.wildcard {
		out = append(out, "*"+m.suffix+":"+m.port)
	}
	sort.Strings(out)
	return out
}
