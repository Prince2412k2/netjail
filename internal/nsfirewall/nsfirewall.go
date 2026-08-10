// Package nsfirewall renders and applies the two nftables rulesets that make up
// the netns containment backend: one inside the namespace that pins all egress at
// the filtering proxy, and one on the host that guarantees the namespace's packets
// are never forwarded or NATted onward.
//
// The two are independent on purpose. The namespace ruleset is what makes traffic
// usable (redirecting 80/443/53 to the proxy); the host ruleset is what makes
// escape impossible. Flushing the namespace ruleset must not restore Internet
// access, so nothing in the host ruleset may depend on the namespace one.
//
// Rendering is separated from applying so the exact ruleset text is unit-testable
// without root, matching the pattern in internal/firewall.
package nsfirewall

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/gateway/netjail/internal/netconf"
)

// Table names. These are fixed rather than derived from the namespace name so that
// teardown and verification can find them without a Config, which matters during
// crash recovery.
const (
	NSTableFilter = "cs_guard"      // inet, inside the namespace
	NSTableNAT    = "cs_nat"        // ip, inside the namespace
	HostTable     = "cs_host_guard" // inet, on the host
)

const cmdTimeout = 10 * time.Second

// RenderNS returns the ruleset applied inside the namespace.
//
// Ordering matters and is the subtlest part of the design. The nat output hook
// runs at priority -100, before the filter output hook at priority 0. So a packet
// to 1.1.1.1:443 has its destination rewritten to the proxy *before* the filter
// chain sees it, and is accepted. A packet to 1.1.1.1:4444 matches no redirect
// rule, still carries its original destination when it reaches the filter chain,
// and is dropped by the policy. That is why the filter chain can safely accept
// "anything addressed to the proxy" without accepting anything else.
func RenderNS(c netconf.Config) string {
	var b strings.Builder

	b.WriteString("flush ruleset\n\n")

	fmt.Fprintf(&b, "table ip %s {\n", NSTableNAT)
	b.WriteString("  chain output {\n")
	b.WriteString("    type nat hook output priority -100; policy accept;\n")
	fmt.Fprintf(&b, "    ip daddr %s return\n", c.HostIP)
	b.WriteString("    oif \"lo\" return\n")
	fmt.Fprintf(&b, "    udp dport 53 dnat to %s\n", c.HostAddr(c.DNSPort))
	fmt.Fprintf(&b, "    tcp dport 80 dnat to %s\n", c.HostAddr(c.HTTPPort))
	fmt.Fprintf(&b, "    tcp dport 443 dnat to %s\n", c.HostAddr(c.HTTPSPort))
	b.WriteString("  }\n")
	b.WriteString("}\n\n")

	fmt.Fprintf(&b, "table inet %s {\n", NSTableFilter)
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority filter; policy drop;\n")
	b.WriteString("    oif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(&b, "    ip daddr %s tcp dport { %d, %d } accept\n", c.HostIP, c.HTTPPort, c.HTTPSPort)
	fmt.Fprintf(&b, "    ip daddr %s udp dport %d accept\n", c.HostIP, c.DNSPort)
	// ICMP to the gateway only, so `ping 10.99.7.1` can diagnose the link while
	// `ping 8.8.8.8` still fails.
	fmt.Fprintf(&b, "    meta l4proto icmp ip daddr %s accept\n", c.HostIP)
	b.WriteString("    counter comment \"cs-egress-denied\" drop\n")
	b.WriteString("  }\n\n")

	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter; policy drop;\n")
	b.WriteString("    iif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    counter drop\n")
	b.WriteString("  }\n\n")

	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority filter; policy drop;\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")

	return b.String()
}

// RenderHost returns the ruleset applied on the host.
//
// This is the layer that survives the namespace ruleset being flushed. It uses its
// own table at a negative priority so it composes with (and runs ahead of)
// whatever Docker, ufw or libvirt have installed, rather than fighting them: the
// chain policy stays accept so bystander traffic is untouched, and only traffic
// on the sandbox veth is dropped.
func RenderHost(c netconf.Config) string {
	var b strings.Builder

	fmt.Fprintf(&b, "table inet %s {\n", HostTable)
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority -200; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q counter comment \"cs-no-forward-in\" drop\n", c.HostIf)
	fmt.Fprintf(&b, "    oifname %q ct state new counter comment \"cs-no-forward-out\" drop\n", c.HostIf)
	b.WriteString("  }\n\n")

	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type nat hook postrouting priority -200; policy accept;\n")
	// A `return` only exits this chain, so this rule is a counter and a statement
	// of intent rather than a hard guarantee. The hard guarantee is that no
	// masquerade rule matching the sandbox subnet exists anywhere, which
	// internal/check verifies directly against the live ruleset.
	fmt.Fprintf(&b, "    ip saddr %s counter comment \"cs-no-nat\" return\n", c.Subnet())
	b.WriteString("  }\n")
	b.WriteString("}\n")

	return b.String()
}

// ApplyHost installs the host ruleset. Must run in the host namespace as root.
func ApplyHost(c netconf.Config) error {
	if err := nft(nil, RenderHost(c)); err != nil {
		return fmt.Errorf("nsfirewall: applying host ruleset: %w", err)
	}
	return nil
}

// ApplyNS installs the namespace ruleset by running nft inside the namespace.
func ApplyNS(c netconf.Config) error {
	if err := nft([]string{"ip", "netns", "exec", c.Namespace}, RenderNS(c)); err != nil {
		return fmt.Errorf("nsfirewall: applying namespace ruleset: %w", err)
	}
	return nil
}

// nft feeds a ruleset to `nft -f -`, optionally wrapped in a prefix command such
// as `ip netns exec <ns>`.
func nft(prefix []string, ruleset string) error {
	argv := append(append([]string{}, prefix...), "nft", "-f", "-")

	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(ruleset)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// TeardownHost removes the host table. Idempotent: an absent table is success, so
// teardown can run unconditionally during recovery from a partial setup.
func TeardownHost() error {
	return deleteTable(nil, "inet", HostTable)
}

// TeardownNS removes both namespace tables. Idempotent. Deleting the namespace
// itself also destroys them; this exists for the case where the namespace is kept
// but its rules are being rebuilt.
func TeardownNS(c netconf.Config) error {
	prefix := []string{"ip", "netns", "exec", c.Namespace}
	if err := deleteTable(prefix, "ip", NSTableNAT); err != nil {
		return err
	}
	return deleteTable(prefix, "inet", NSTableFilter)
}

func deleteTable(prefix []string, family, name string) error {
	argv := append(append([]string{}, prefix...), "nft", "delete", "table", family, name)

	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		return nil
	}
	msg := strings.ToLower(stderr.String())
	// Both "No such file or directory" and "does not exist" mean the table (or
	// the namespace holding it) is already gone.
	if strings.Contains(msg, "no such file") || strings.Contains(msg, "does not exist") {
		return nil
	}
	return fmt.Errorf("nsfirewall: deleting table %s %s: %s", family, name, strings.TrimSpace(stderr.String()))
}

// DumpRuleset returns the live host ruleset as JSON, for the containment checks
// that must prove no masquerade rule matches the sandbox subnet.
func DumpRuleset() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "nft", "-j", "list", "ruleset")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nsfirewall: nft -j list ruleset: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// DumpNSRuleset returns the live ruleset from inside the namespace.
func DumpNSRuleset(c netconf.Config) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", c.Namespace, "nft", "list", "ruleset")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nsfirewall: listing namespace ruleset: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
