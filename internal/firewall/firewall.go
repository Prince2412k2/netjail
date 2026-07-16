package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/gateway/netjail/internal/api"
)

// runIDPattern bounds what we accept as a runID: it ends up embedded in an nft
// table name and a log prefix string, so it must be safe to splice into ruleset
// text without any quoting/escaping concerns.
var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// cgroupPathPattern bounds cgroupRelPath: it is spliced into the ruleset as a
// double-quoted nft string literal, so it must not contain quotes, backslashes,
// or newlines.
var cgroupPathPattern = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)

// Handle is a live, applied nftables ruleset for one run. It implements
// api.AllowSet.
type Handle struct {
	runID string
	table string // sanitized nft table name, e.g. "netjail_abc123"
}

// tableName derives the nft table identifier for a run. nft identifiers may
// contain letters, digits and underscores, and must not start with a digit;
// runID characters outside that set are folded to '_'.
func tableName(runID string) string {
	var b strings.Builder
	for _, r := range runID {
		switch {
		case r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	s := b.String()
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		s = "_" + s
	}
	return "netjail_" + s
}

// cgroupLevel returns the nft "socket cgroupv2 level N" value for a cgroup path
// relative to the cgroup v2 mount root, and the trimmed path used as the quoted
// match string. E.g. "netjail/abc123" -> level 2, path "netjail/abc123".
func cgroupLevel(cgroupRelPath string) (level int, trimmed string, err error) {
	trimmed = strings.Trim(cgroupRelPath, "/")
	if trimmed == "" {
		return 0, "", errors.New("cgroupRelPath must not be empty")
	}
	if !cgroupPathPattern.MatchString(trimmed) {
		return 0, "", fmt.Errorf("cgroupRelPath %q contains disallowed characters", cgroupRelPath)
	}
	parts := strings.Split(trimmed, "/")
	return len(parts), trimmed, nil
}

// render builds the full nft ruleset text for a run.
func render(runID, cgroupRelPath, dnsProxyAddr string, mode api.RunMode) (string, error) {
	if !runIDPattern.MatchString(runID) {
		return "", fmt.Errorf("runID %q must match %s", runID, runIDPattern.String())
	}
	level, path, err := cgroupLevel(cgroupRelPath)
	if err != nil {
		return "", err
	}
	dnsHost, dnsPort, err := net.SplitHostPort(dnsProxyAddr)
	if err != nil {
		return "", fmt.Errorf("dnsProxyAddr %q must be host:port: %w", dnsProxyAddr, err)
	}
	_ = dnsHost // the proxy runs on the daemon host; redirect always targets it locally

	table := tableName(runID)
	sock := fmt.Sprintf("socket cgroupv2 level %d %q", level, path)

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", table)
	fmt.Fprintf(&b, "  set allow4 {\n")
	fmt.Fprintf(&b, "    type ipv4_addr\n")
	fmt.Fprintf(&b, "    flags interval,timeout\n")
	fmt.Fprintf(&b, "  }\n\n")

	fmt.Fprintf(&b, "  chain nat_out {\n")
	fmt.Fprintf(&b, "    type nat hook output priority -100; policy accept;\n")
	fmt.Fprintf(&b, "    %s udp dport 53 redirect to :%s\n", sock, dnsPort)
	fmt.Fprintf(&b, "    %s tcp dport 53 redirect to :%s\n", sock, dnsPort)
	fmt.Fprintf(&b, "  }\n\n")

	fmt.Fprintf(&b, "  chain out {\n")
	fmt.Fprintf(&b, "    type filter hook output priority 0; policy accept;\n")
	fmt.Fprintf(&b, "    %s meta nfproto ipv6 drop\n", sock)
	if mode == api.ModeEnforce {
		fmt.Fprintf(&b, "    %s ip daddr @allow4 log prefix \"netjail_%s allow \" group 0 counter accept\n", sock, runID)
	}
	fmt.Fprintf(&b, "    %s ip daddr 127.0.0.0/8 accept\n", sock)
	// Catch-all default deny for the cgroup: match ANY protocol (not just tcp/udp) so
	// ICMP and everything else fail closed (FR-006). The chain policy must stay `accept`
	// because this hook sees all host output — a drop policy would break bystanders — so
	// the cgroup-scoped drop rule is what enforces default-deny for this run.
	fmt.Fprintf(&b, "    %s log prefix \"netjail_%s block \" group 0 counter drop\n", sock, runID)
	fmt.Fprintf(&b, "  }\n")
	fmt.Fprintf(&b, "}\n")

	return b.String(), nil
}

// RenderOnly returns the nft ruleset text for a run without applying it. Safe to
// call without root; used by unit tests and diagnostics.
func RenderOnly(runID, cgroupRelPath, dnsProxyAddr string, mode api.RunMode) (string, error) {
	return render(runID, cgroupRelPath, dnsProxyAddr, mode)
}

// Setup creates and applies the nftables table for a run: a filter chain that
// default-denies the run's cgroup except to IPs in the allow-set (FR-006, FR-008),
// a nat chain redirecting the cgroup's DNS traffic to the daemon's proxy (FR-007),
// and an IPv6 drop for fail-closed behavior. In api.ModeObserve, the allow-set is
// never populated, so everything from the cgroup is logged then dropped (FR-010).
func Setup(runID, cgroupRelPath, dnsProxyAddr string, mode api.RunMode) (*Handle, error) {
	ruleset, err := render(runID, cgroupRelPath, dnsProxyAddr, mode)
	if err != nil {
		return nil, err
	}
	if err := applyRuleset(ruleset); err != nil {
		return nil, fmt.Errorf("applying nft ruleset for run %s: %w", runID, err)
	}
	return &Handle{runID: runID, table: tableName(runID)}, nil
}

func applyRuleset(ruleset string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft -f: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// Add implements api.AllowSet: it adds ip to the run's allow4 set, with an
// expiry of ttlSeconds (0 means no timeout / permanent for the life of the run).
func (h *Handle) Add(runID string, ip string, ttlSeconds int) error {
	if h == nil {
		return errors.New("firewall: nil Handle")
	}
	if runID != h.runID {
		return fmt.Errorf("firewall: Add called with runID %q, handle is for %q", runID, h.runID)
	}
	// Accept either a single IPv4 address or an IPv4 CIDR block; the allow4 set has
	// `flags interval`, so a range like 10.0.0.0/8 is a valid element (FR-009 CIDR).
	var elem string
	if strings.Contains(ip, "/") {
		netIP, ipNet, err := net.ParseCIDR(ip)
		if err != nil || netIP.To4() == nil {
			return fmt.Errorf("firewall: %q is not a valid IPv4 CIDR", ip)
		}
		elem = ipNet.String()
	} else {
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			return fmt.Errorf("firewall: %q is not a valid IPv4 address", ip)
		}
		elem = parsed.To4().String()
	}
	if ttlSeconds > 0 {
		elem = fmt.Sprintf("%s timeout %ds", elem, ttlSeconds)
	}
	cmdline := fmt.Sprintf("add element inet %s allow4 { %s }\n", h.table, elem)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(cmdline)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("firewall: adding %s to run %s allow-set: %w: %s", ip, runID, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// Teardown deletes the run's nft table (and everything in it: sets, chains,
// rules). It is idempotent: tearing down an already-gone table is not an error.
func (h *Handle) Teardown() error {
	if h == nil {
		return errors.New("firewall: nil Handle")
	}
	return teardownTable(h.table)
}

// TeardownByRunID deletes a run's nft table given only its runID, for crash recovery
// where no Handle survives. It uses the same table-naming as Setup, so callers must not
// reimplement the sanitization (a hyphen in the runID becomes an underscore in the
// table name). Idempotent: a missing table is success.
func TeardownByRunID(runID string) error {
	return teardownTable(tableName(runID))
}

func teardownTable(table string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "delete", "table", "inet", table)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return nil
	}
	msg := strings.ToLower(stderr.String())
	if strings.Contains(msg, "no such file") || strings.Contains(msg, "does not exist") {
		// Table already gone: idempotent success.
		return nil
	}
	return fmt.Errorf("firewall: deleting table %s: %w: %s", table, err, strings.TrimSpace(stderr.String()))
}
