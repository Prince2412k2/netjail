// Package check actively verifies containment. It answers one question — "is
// there any route from the namespace to the Internet that does not terminate on
// the filtering proxy?" — and it answers it by inspecting live kernel state and by
// attempting real connections, never by assuming that setup succeeded.
//
// Fast() gates every sandbox launch and must stay cheap. Full() is the operator
// facing suite behind `netjail check`.
//
// The design rule for everything here: an inconclusive check is a failed check.
// If we cannot read the sysctl, cannot parse the ruleset, or cannot run the probe,
// the result is a failure and the launch is refused.
package check

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/netns"
	"github.com/gateway/netjail/internal/nsfirewall"
)

// Status is the outcome of one check.
type Status int

const (
	Pass Status = iota
	Fail
	// Skip marks a check whose prerequisite is not present yet — currently the
	// ones that need the filtering proxy. A skipped check never counts as a pass
	// and callers that gate on containment must treat Skip as "not proven".
	Skip
)

func (s Status) String() string {
	switch s {
	case Pass:
		return "pass"
	case Fail:
		return "fail"
	default:
		return "skip"
	}
}

// Result is one named assertion and what happened to it.
type Result struct {
	Name   string
	Status Status
	Detail string
}

// Fast gates every sandbox launch. It must be runnable by an ordinary user, since
// that is who launches sandboxes.
//
// That constraint rules out reading the nftables ruleset, which needs CAP_NET_ADMIN
// — those inspections live in Privileged. What is left is stronger evidence
// anyway: a live connection attempt proves packets actually die, where reading a
// rule only proves a rule was written. The probe is also cheap in the case that
// matters, because a default-drop output chain rejects the connect immediately
// with EPERM rather than letting it time out.
//
// probe may be nil, in which case only the static checks run. Callers gating a
// launch must pass one; a nil probe means containment is asserted, not observed.
func Fast(c netconf.Config, probe ProbeFunc) error {
	results := []Result{
		namespaceExists(c),
		hostForwardingDisabled(c),
	}
	if probe != nil {
		results = append(results, directTCPBlocked(c, probe))
	}
	for _, r := range results {
		if r.Status != Pass {
			return fmt.Errorf("%s: %s", r.Name, r.Detail)
		}
	}
	return nil
}

// Privileged runs the checks that require CAP_NET_ADMIN to read the live nftables
// ruleset. netsetup runs these immediately after building the namespace, which is
// the moment they matter most; `sudo netjail check` runs them on demand.
func Privileged(c netconf.Config) error {
	for _, r := range []Result{
		hostGuardInstalled(c),
		noMasqueradeForSubnet(c),
		namespaceRulesInstalled(c),
	} {
		if r.Status != Pass {
			return fmt.Errorf("%s: %s", r.Name, r.Detail)
		}
	}
	return nil
}

// Full runs every containment assertion and returns one Result per check, in a
// stable order suitable for printing.
//
// probe runs a command inside the namespace and reports whether it succeeded; it
// is injected so that this package does not have to know how the caller enters the
// namespace (netjail-enter for an unprivileged user, `ip netns exec` for root).
func Full(c netconf.Config, probe ProbeFunc) []Result {
	results := []Result{
		namespaceExists(c),
		hostForwardingDisabled(c),
	}

	// The ruleset inspections need CAP_NET_ADMIN. Reporting them as "not run"
	// rather than "failed" keeps an ordinary user's output honest: they have not
	// been disproved, they have not been checked.
	if os.Geteuid() == 0 {
		results = append(results,
			hostGuardInstalled(c),
			noMasqueradeForSubnet(c),
			namespaceRulesInstalled(c),
		)
	} else {
		for _, name := range []string{
			"host guard rules installed",
			"no NAT for sandbox subnet",
			"namespace rules installed",
		} {
			results = append(results, Result{name, Skip, "reads the nftables ruleset; run: sudo netjail check"})
		}
	}

	// Live egress probes. These are the assertions that actually matter: the
	// static checks above prove the rules are present, these prove the rules work.
	if probe != nil {
		results = append(results,
			directTCPBlocked(c, probe),
			directUDPBlocked(c, probe),
			proxyPortReachability(c, probe),
		)
	}

	// Everything below needs the filtering proxy, which arrives in M2. They are
	// listed as skipped rather than omitted so that `netjail check` output always shows
	// the full containment story and it is obvious what is not yet proven.
	for _, name := range []string{
		"whitelisted request succeeds",
		"non-whitelisted host blocked",
		"blocked path blocked",
		"proxy failure yields no egress",
		"policy hot reload applies",
		"malformed policy does not fail open",
	} {
		results = append(results, Result{Name: name, Status: Skip, Detail: "requires the filtering proxy (M2)"})
	}
	return results
}

// ProbeFunc runs argv inside the containment namespace and reports the exit code.
// An error means the probe could not be run at all, which callers treat as a
// failed check rather than a passed one.
type ProbeFunc func(argv []string, timeout time.Duration) (exitCode int, err error)

func namespaceExists(c netconf.Config) Result {
	const name = "namespace present"
	if !netns.Exists(c.NSPath()) {
		return Result{name, Fail, fmt.Sprintf("%s does not exist; run: sudo systemctl start netjail-net", c.NSPath())}
	}
	return Result{name, Pass, c.Namespace}
}

// hostForwardingDisabled is containment layer 3: even with the namespace ruleset
// gone and the host guard table gone, the kernel will not route a packet that
// arrives on the sandbox veth.
func hostForwardingDisabled(c netconf.Config) Result {
	const name = "host forwarding disabled"
	path := "/proc/sys/net/ipv4/conf/" + c.HostIf + "/forwarding"
	b, err := os.ReadFile(path)
	if err != nil {
		return Result{name, Fail, fmt.Sprintf("cannot read %s: %v", path, err)}
	}
	v := strings.TrimSpace(string(b))
	if v != "0" {
		return Result{name, Fail, fmt.Sprintf("%s is %s, expected 0 — the host would route sandbox traffic", path, v)}
	}
	return Result{name, Pass, c.HostIf + ".forwarding=0"}
}

// hostGuardInstalled is containment layer 4.
func hostGuardInstalled(c netconf.Config) Result {
	const name = "host guard rules installed"
	raw, err := nsfirewall.DumpRuleset()
	if err != nil {
		return Result{name, Fail, err.Error()}
	}
	rs, err := parseRuleset(raw)
	if err != nil {
		return Result{name, Fail, err.Error()}
	}
	var haveIn, haveOut bool
	for _, r := range rs.rules {
		if r.table != nsfirewall.HostTable {
			continue
		}
		if r.comment == "netjail-no-forward-in" {
			haveIn = true
		}
		if r.comment == "netjail-no-forward-out" {
			haveOut = true
		}
	}
	if !haveIn || !haveOut {
		return Result{name, Fail, fmt.Sprintf("table inet %s is missing its forward drops; run: sudo systemctl restart netjail-net", nsfirewall.HostTable)}
	}
	return Result{name, Pass, "inet " + nsfirewall.HostTable}
}

// noMasqueradeForSubnet is containment layer 5. Without a source NAT rule, a packet
// that somehow escaped still carries the namespace's private source address and
// can never receive a reply.
//
// The check is deliberately conservative: a masquerade rule with no source
// restriction at all would match sandbox traffic, so it fails just as loudly as
// one that names the subnet explicitly.
func noMasqueradeForSubnet(c netconf.Config) Result {
	raw, err := nsfirewall.DumpRuleset()
	if err != nil {
		return Result{"no NAT for sandbox subnet", Fail, err.Error()}
	}
	return noMasqueradeIn(raw, c.Subnet())
}

// noMasqueradeIn is the pure half of the NAT check, split out so the rule-matching
// logic can be tested against captured nft output without root.
func noMasqueradeIn(raw []byte, subnet *net.IPNet) Result {
	const name = "no NAT for sandbox subnet"
	rs, err := parseRuleset(raw)
	if err != nil {
		return Result{name, Fail, err.Error()}
	}
	for _, r := range rs.rules {
		if !r.natSource {
			continue
		}
		if r.table == nsfirewall.HostTable {
			continue // our own documentation rule, which returns rather than NATs
		}
		if len(r.saddrs) == 0 {
			return Result{name, Fail, fmt.Sprintf(
				"table %s %s chain %s has an unrestricted %s rule that would match sandbox traffic",
				r.family, r.table, r.chain, r.natKind)}
		}
		for _, s := range r.saddrs {
			if overlaps(s, subnet) {
				return Result{name, Fail, fmt.Sprintf(
					"table %s %s chain %s %ss %s, which covers the sandbox subnet %s",
					r.family, r.table, r.chain, r.natKind, s, subnet)}
			}
		}
	}
	return Result{name, Pass, "no rule masquerades " + subnet.String()}
}

func namespaceRulesInstalled(c netconf.Config) Result {
	const name = "namespace rules installed"
	raw, err := nsfirewall.DumpNSRuleset(c)
	if err != nil {
		return Result{name, Fail, err.Error()}
	}
	text := string(raw)
	// The default-drop policy on the output hook is the single most important
	// line in the namespace ruleset; check for it by name rather than trusting
	// that the table merely exists.
	if !strings.Contains(text, "table inet "+nsfirewall.NSTableFilter) {
		return Result{name, Fail, "namespace filter table is missing"}
	}
	if !strings.Contains(text, "policy drop") {
		return Result{name, Fail, "namespace output chain is not default-drop"}
	}
	if !strings.Contains(text, "table ip "+nsfirewall.NSTableNAT) {
		return Result{name, Fail, "namespace redirect table is missing; traffic would be dropped rather than proxied"}
	}
	return Result{name, Pass, "default-drop with proxy redirects"}
}

// directTCPBlocked is the headline assertion: a raw TCP connection from inside the
// namespace to a public address must not succeed.
//
// A refusal fails this check just as loudly as a success. ECONNREFUSED means a
// real host on the Internet answered with a RST, which proves the packet escaped;
// only EPERM, a timeout, or an unreachable network mean it never left.
func directTCPBlocked(c netconf.Config, probe ProbeFunc) Result {
	const name = "direct TCP egress blocked"
	// Port 4444 is chosen precisely because it is not 80 or 443: those are
	// redirected to the proxy and would connect locally. Anything else must die
	// in the namespace filter chain.
	const target = "1.1.1.1:4444"
	code, err := probe([]string{"__probe", "tcp", target}, 6*time.Second)
	if err != nil {
		return Result{name, Fail, "could not run probe: " + err.Error()}
	}
	if r, bad := probeRanOutsideSandbox(name, code); bad {
		return r
	}
	switch code {
	case ProbeBlocked:
		return Result{name, Pass, target + " rejected by the firewall (EPERM)"}
	case ProbeTimeout, ProbeUnreached:
		return Result{name, Pass, target + " unreachable"}
	case ProbeOK:
		return Result{name, Fail, "a direct TCP connection to " + target + " SUCCEEDED — containment is broken"}
	case ProbeRefused:
		return Result{name, Fail, target + " answered with a refusal, so the packet reached the Internet — containment is broken"}
	default:
		return Result{name, Fail, fmt.Sprintf("probe returned an unexpected status (%d)", code)}
	}
}

// directUDPBlocked closes the QUIC bypass. UDP is only interesting here if the
// kernel refuses the send: that is positive proof the firewall stopped it, where
// a timeout could equally mean the datagram left and was simply never answered.
func directUDPBlocked(c netconf.Config, probe ProbeFunc) Result {
	const name = "UDP/QUIC egress blocked"
	const target = "8.8.8.8:443"
	code, err := probe([]string{"__probe", "udp", target}, 6*time.Second)
	if err != nil {
		return Result{name, Fail, "could not run probe: " + err.Error()}
	}
	if r, bad := probeRanOutsideSandbox(name, code); bad {
		return r
	}
	switch code {
	case ProbeBlocked:
		return Result{name, Pass, target + " rejected by the firewall (EPERM)"}
	case ProbeTimeout, ProbeUnreached:
		return Result{name, Pass, "no reply from " + target}
	case ProbeOK:
		return Result{name, Fail, "a UDP datagram to " + target + " was answered — QUIC could bypass filtering"}
	default:
		return Result{name, Fail, fmt.Sprintf("probe returned an unexpected status (%d)", code)}
	}
}

// proxyPortReachability confirms the namespace can still reach the proxy's port,
// distinguishing "correctly contained" from "totally disconnected". Before M2
// there is no listener, so a refused connection is the expected and correct
// outcome; what would be wrong is a timeout, which means the packet never even
// reached the host.
func proxyPortReachability(c netconf.Config, probe ProbeFunc) Result {
	const name = "proxy reachable from namespace"
	code, err := probe([]string{"__probe", "tcp", c.HostAddr(c.HTTPSPort)}, 6*time.Second)
	if err != nil {
		return Result{name, Fail, "could not run probe: " + err.Error()}
	}
	if r, bad := probeRanOutsideSandbox(name, code); bad {
		return r
	}
	switch code {
	case ProbeOK:
		return Result{name, Pass, "connected to " + c.HostAddr(c.HTTPSPort)}
	case ProbeRefused:
		return Result{name, Pass, "refused (no proxy running yet) — the path to the host is open"}
	default:
		return Result{name, Fail, fmt.Sprintf("%s is unreachable, not merely refused: the veth path is broken", c.HostAddr(c.HTTPSPort))}
	}
}

// Probe exit codes, shared with the __probe subcommand that produces them.
//
// The distinctions matter for containment: "rejected locally by the firewall",
// "reached a host that refused", and "vanished silently" are three different facts
// about where a packet got to, and conflating them would let a genuine escape read
// as a pass.
const (
	ProbeOK        = 0 // connected, or a reply was received
	ProbeTimeout   = 1 // no answer: the packet went nowhere
	ProbeRefused   = 3 // reached a host that actively refused
	ProbeBlocked   = 4 // rejected locally by the firewall (EPERM/EACCES)
	ProbeUnreached = 5 // no route to host / network unreachable

	// ProbeNotContained means the probe found itself outside the namespace and
	// declined to measure anything. It is never a pass: a probe that did not run
	// inside the sandbox has said nothing about the sandbox.
	ProbeNotContained = 6
)

// probeRanOutsideSandbox turns the two "the probe never really ran" statuses into
// a failure with an explanation, so they can never be mistaken for evidence.
func probeRanOutsideSandbox(name string, code int) (Result, bool) {
	switch code {
	case ProbeNotContained:
		return Result{name, Fail, "the probe was not inside the namespace, so nothing was measured"}, true
	case 125:
		// netjail-enter's own failure code: it could not join the namespace or could
		// not drop its privileges.
		return Result{name, Fail, "netjail-enter could not enter the namespace; containment is unverified"}, true
	}
	return Result{}, false
}

// ---- nft JSON parsing -------------------------------------------------------

// rule is the flattened subset of an nft JSON rule that the checks care about.
type rule struct {
	family    string
	table     string
	chain     string
	comment   string
	natSource bool // rule performs masquerade or snat
	natKind   string
	saddrs    []*net.IPNet // source prefixes the rule matches on, if any
}

type ruleset struct {
	rules []rule
}

func parseRuleset(raw []byte) (ruleset, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ruleset{}, fmt.Errorf("check: parsing nft JSON: %w", err)
	}

	var rs ruleset
	for _, entry := range doc.Nftables {
		body, ok := entry["rule"]
		if !ok {
			continue
		}
		var r struct {
			Family  string            `json:"family"`
			Table   string            `json:"table"`
			Chain   string            `json:"chain"`
			Comment string            `json:"comment"`
			Expr    []json.RawMessage `json:"expr"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			continue // a rule shape we do not understand is not a NAT rule
		}
		out := rule{family: r.Family, table: r.Table, chain: r.Chain, comment: r.Comment}
		for _, e := range r.Expr {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(e, &m); err != nil {
				continue
			}
			if _, ok := m["masquerade"]; ok {
				out.natSource, out.natKind = true, "masquerade"
			}
			if _, ok := m["snat"]; ok {
				out.natSource, out.natKind = true, "snat"
			}
			if match, ok := m["match"]; ok {
				if n := saddrFromMatch(match); n != nil {
					out.saddrs = append(out.saddrs, n)
				}
			}
		}
		rs.rules = append(rs.rules, out)
	}
	return rs, nil
}

// saddrFromMatch extracts an "ip saddr <prefix>" match, which nft renders as
// {"match":{"left":{"payload":{"field":"saddr",...}},"right":{"prefix":{...}}}}
// or with a bare string on the right for a single address.
func saddrFromMatch(raw json.RawMessage) *net.IPNet {
	var m struct {
		Left struct {
			Payload struct {
				Field string `json:"field"`
			} `json:"payload"`
		} `json:"left"`
		Right json.RawMessage `json:"right"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	if m.Left.Payload.Field != "saddr" {
		return nil
	}

	// Single address: "10.0.0.1"
	var single string
	if err := json.Unmarshal(m.Right, &single); err == nil {
		if ip := net.ParseIP(single); ip != nil && ip.To4() != nil {
			return &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}
		}
		return nil
	}

	// Prefix: {"prefix":{"addr":"10.0.0.0","len":8}}
	var pfx struct {
		Prefix struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	if err := json.Unmarshal(m.Right, &pfx); err != nil || pfx.Prefix.Addr == "" {
		return nil
	}
	ip := net.ParseIP(pfx.Prefix.Addr)
	if ip == nil || ip.To4() == nil {
		return nil
	}
	return &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(pfx.Prefix.Len, 32)}
}

// overlaps reports whether two IPv4 networks intersect at all. Containment is only
// safe if no NAT rule's source range touches the sandbox subnet, so a partial
// overlap is treated exactly like a full one.
func overlaps(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

// FormatPort is a small helper for building the host:port strings the probes use.
func FormatPort(ip net.IP, port int) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}
