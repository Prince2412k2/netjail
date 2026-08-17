package nsfirewall

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/netconf"
)

// The namespace output chain must default to drop. Everything else in the design
// assumes it; if this line ever regresses, the namespace becomes a normal host
// with a few redirect rules.
func TestNSOutputChainDefaultsToDrop(t *testing.T) {
	got := RenderNS(netconf.Default())
	if !strings.Contains(got, "type filter hook output priority filter; policy drop;") {
		t.Fatalf("namespace output chain is not default-drop:\n%s", got)
	}
}

// The nat hook must run at a lower priority number than the filter hook, so a
// redirected packet reaches the filter chain already rewritten to the proxy
// address. If these ever invert, every redirect rule stops matching and the
// sandbox loses all connectivity — fail-closed, but broken.
func TestNATRunsBeforeFilter(t *testing.T) {
	got := RenderNS(netconf.Default())
	if !strings.Contains(got, "type nat hook output priority -100;") {
		t.Fatalf("nat output hook is not at priority -100:\n%s", got)
	}
}

func TestNSRedirectsOnlyWebAndDNS(t *testing.T) {
	c := netconf.Default()
	got := RenderNS(c)

	// Derived from the config rather than written out, so changing a default port
	// cannot silently invalidate what this asserts.
	for _, want := range []string{
		fmt.Sprintf("udp dport 53 dnat to %s", c.HostAddr(c.DNSPort)),
		fmt.Sprintf("tcp dport 80 dnat to %s", c.HostAddr(c.HTTPPort)),
		fmt.Sprintf("tcp dport 443 dnat to %s", c.HostAddr(c.HTTPSPort)),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing redirect %q", want)
		}
	}
	// Any other port must have no redirect, so it falls through to the drop.
	if strings.Contains(got, "dport 22") || strings.Contains(got, "dport 4444") {
		t.Error("ruleset redirects a port it should be dropping")
	}
}

// The namespace may only reach the proxy's three ports on the host address.
func TestNSAcceptsOnlyProxyPorts(t *testing.T) {
	c := netconf.Default()
	got := RenderNS(c)

	wantTCP := fmt.Sprintf("ip daddr %s tcp dport { %d, %d } accept", c.HostIP, c.HTTPPort, c.HTTPSPort)
	if !strings.Contains(got, wantTCP) {
		t.Errorf("missing the proxy TCP accept rule %q:\n%s", wantTCP, got)
	}
	wantUDP := fmt.Sprintf("ip daddr %s udp dport %d accept", c.HostIP, c.DNSPort)
	if !strings.Contains(got, wantUDP) {
		t.Errorf("missing the DNS stub accept rule %q:\n%s", wantUDP, got)
	}
	// The accept rules must be scoped to the host address. An unqualified port
	// accept would let the sandbox reach port 8443 anywhere on the Internet.
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "accept") && strings.Contains(line, "dport") {
			if !strings.Contains(line, "ip daddr "+c.HostIP.String()) {
				t.Errorf("port accept rule is not scoped to the proxy address: %q", line)
			}
		}
	}
}

// The host ruleset is the layer that survives the namespace ruleset being flushed,
// so it must not reference the namespace tables in any way.
func TestHostGuardIsIndependentOfNamespace(t *testing.T) {
	got := RenderHost(netconf.Default())
	for _, forbidden := range []string{NSTableFilter, NSTableNAT} {
		if strings.Contains(got, forbidden) {
			t.Errorf("host ruleset references namespace table %q; the layers must be independent", forbidden)
		}
	}
}

func TestHostGuardDropsForwardingBothWays(t *testing.T) {
	c := netconf.Default()
	got := RenderHost(c)

	if !strings.Contains(got, `iifname "netjail0" counter drop comment "netjail-no-forward-in"`) {
		t.Errorf("missing inbound forward drop:\n%s", got)
	}
	if !strings.Contains(got, `oifname "netjail0" ct state new counter drop comment "netjail-no-forward-out"`) {
		t.Errorf("missing outbound forward drop:\n%s", got)
	}
	// A negative priority is what puts this ahead of Docker's and ufw's chains.
	if !strings.Contains(got, "type filter hook forward priority -200;") {
		t.Errorf("forward chain must run ahead of other rulesets:\n%s", got)
	}
	// The chain policy stays accept so bystander traffic on other interfaces is
	// untouched; only the sandbox veth is dropped.
	if !strings.Contains(got, "priority -200; policy accept;") {
		t.Errorf("host chain policy must be accept so it composes with other tools:\n%s", got)
	}
}

func TestRenderFollowsConfig(t *testing.T) {
	c := netconf.Default()
	c.HostIf = "test-veth"
	c.HTTPSPort = 19443

	host := RenderHost(c)
	if !strings.Contains(host, `"test-veth"`) {
		t.Errorf("host ruleset ignored the configured interface name")
	}
	ns := RenderNS(c)
	if !strings.Contains(ns, "19443") {
		t.Errorf("namespace ruleset ignored the configured proxy port")
	}
}

// nft's grammar puts `comment` at the end of a rule, after the verdict. Writing
// `counter comment "x" drop` is a syntax error that no amount of reading the
// rendered text makes obvious, and it took a failed service start to find.
func TestCommentFollowsTheVerdict(t *testing.T) {
	c := netconf.Default()
	for _, ruleset := range []string{RenderNS(c), RenderHost(c)} {
		for _, line := range strings.Split(ruleset, "\n") {
			i := strings.Index(line, "comment ")
			if i < 0 {
				continue
			}
			// Nothing but the comment string itself may follow.
			rest := strings.TrimSpace(line[i+len("comment "):])
			if !strings.HasPrefix(rest, `"`) || strings.Count(rest, `"`) != 2 || !strings.HasSuffix(rest, `"`) {
				t.Errorf("comment must be the last element of the rule: %q", strings.TrimSpace(line))
			}
		}
	}
}

// The real check: hand both rulesets to nft in check mode. This is the only test
// that can catch a grammar mistake, and it is skipped rather than failed where nft
// is unavailable so the suite still runs in a container.
func TestRulesetsParse(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	c := netconf.Default()

	for name, ruleset := range map[string]string{
		"namespace": RenderNS(c),
		"host":      RenderHost(c),
	} {
		cmd := exec.Command("nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(ruleset)
		out, err := cmd.CombinedOutput()
		if err == nil {
			continue
		}
		// `nft -c` still consults the kernel, so an unprivileged run cannot
		// distinguish a grammar error from a permissions one. Only the former is
		// a test failure.
		if strings.Contains(strings.ToLower(string(out)), "permission denied") ||
			strings.Contains(strings.ToLower(string(out)), "not permitted") {
			t.Skipf("nft needs root here: %s", strings.TrimSpace(string(out)))
		}
		t.Errorf("%s ruleset does not parse:\n%s\n--- ruleset ---\n%s", name, out, ruleset)
	}
}
