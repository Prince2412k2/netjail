// Package netconf holds the addressing and naming for the netns containment
// backend: the namespace name, the veth pair, the point-to-point subnet, and the
// ports the filtering proxy listens on.
//
// Every other package derives its behaviour from a Config rather than hardcoding
// names, so the nft rules, the setup steps, and the containment checks can never
// disagree about which interface or address they mean. Pure data and validation:
// no root, no network, no I/O beyond reading the optional override file.
package netconf

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// DefaultPath is the optional system-wide override file. Its absence is not an
// error: the built-in defaults are a complete, working configuration.
const DefaultPath = "/etc/netjail/net.conf"

// Config is the complete addressing plan for one containment namespace.
//
// The subnet is deliberately a /30: exactly two usable addresses, so there is no
// room for a third host and the namespace's "gateway" is a host-local veth
// endpoint rather than a router. Nothing forwards through HostIP; it is the
// address the proxy listens on.
type Config struct {
	Namespace string // network namespace name, e.g. "netjail"
	HostIf    string // veth end that stays in the host namespace
	NSIf      string // veth end moved into the namespace
	HostIP    net.IP // host-side address; the proxy binds here
	NSIP      net.IP // namespace-side address
	PrefixLen int    // shared prefix length; 30 by design

	// Proxy listener ports. All above 1024 so the proxy needs no capability, and
	// all chosen to avoid the common ports a wildcard listener is likely to hold.
	HTTPPort  int // transparent + explicit HTTP proxy
	HTTPSPort int // transparent TLS (SNI) interception
	DNSPort   int // stub resolver
}

// Default returns the built-in configuration. Callers that do not need overrides
// can use this directly.
func Default() Config {
	return Config{
		Namespace: "netjail",
		HostIf:    "netjail0",
		NSIf:      "netjail1",
		HostIP:    net.IPv4(10, 99, 7, 1),
		NSIP:      net.IPv4(10, 99, 7, 2),
		PrefixLen: 30,
		// Deliberately obscure ports. These are reached only through the
		// namespace's redirect rules, so their values are arbitrary — but a
		// wildcard listener anywhere on the machine (0.0.0.0:8080 is the classic)
		// takes precedence over our specific bind on the veth address, so popular
		// ports like 8080, 8443 and 5353 are exactly the wrong choice.
		HTTPPort:  47080,
		HTTPSPort: 47443,
		DNSPort:   47053,
	}
}

// Load returns Default() overlaid with any key=value pairs in path. A missing file
// yields the defaults; a malformed one is an error, because silently falling back
// to defaults when the operator meant something else could place the namespace on
// a subnet that collides with a real route.
func Load(path string) (Config, error) {
	cfg := Default()

	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, cfg.Validate()
	}
	if err != nil {
		return Config{}, fmt.Errorf("netconf: opening %s: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok {
			return Config{}, fmt.Errorf("netconf: %s:%d: expected key=value, got %q", path, line, text)
		}
		if err := cfg.set(strings.TrimSpace(key), strings.TrimSpace(value)); err != nil {
			return Config{}, fmt.Errorf("netconf: %s:%d: %w", path, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		return Config{}, fmt.Errorf("netconf: reading %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("netconf: %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) set(key, value string) error {
	parseIP := func(dst *net.IP) error {
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("%s: %q is not an IPv4 address", key, value)
		}
		*dst = ip.To4()
		return nil
	}
	parsePort := func(dst *int) error {
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("%s: %q is not a number", key, value)
		}
		*dst = n
		return nil
	}

	switch key {
	case "namespace":
		c.Namespace = value
	case "host_if":
		c.HostIf = value
	case "ns_if":
		c.NSIf = value
	case "host_ip":
		return parseIP(&c.HostIP)
	case "ns_ip":
		return parseIP(&c.NSIP)
	case "prefix_len":
		return parsePort(&c.PrefixLen)
	case "http_port":
		return parsePort(&c.HTTPPort)
	case "https_port":
		return parsePort(&c.HTTPSPort)
	case "dns_port":
		return parsePort(&c.DNSPort)
	default:
		// Unknown keys are rejected rather than ignored: a typo like "hostip"
		// would otherwise leave the namespace on an address the operator did not
		// intend, and every downstream rule would follow the wrong plan.
		return fmt.Errorf("unknown key %q", key)
	}
	return nil
}

// ifacePattern-equivalent check. Interface names are spliced into nft rulesets and
// ip(8) command lines, so they are restricted to a conservative set rather than
// quoted, matching how internal/firewall bounds its identifiers.
func validIfaceName(s string) bool {
	if s == "" || len(s) > 15 { // IFNAMSIZ - 1
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	return true
}

// Validate rejects any configuration that would produce an unsafe or nonsensical
// topology. It is called by Load and again by the setup path, because a Config
// built in code rather than parsed still has to hold.
func (c Config) Validate() error {
	if !validIfaceName(c.Namespace) {
		return fmt.Errorf("namespace %q is not a valid name", c.Namespace)
	}
	if !validIfaceName(c.HostIf) {
		return fmt.Errorf("host_if %q is not a valid interface name", c.HostIf)
	}
	if !validIfaceName(c.NSIf) {
		return fmt.Errorf("ns_if %q is not a valid interface name", c.NSIf)
	}
	if c.HostIf == c.NSIf {
		return errors.New("host_if and ns_if must differ")
	}
	if c.HostIP.To4() == nil {
		return errors.New("host_ip must be an IPv4 address")
	}
	if c.NSIP.To4() == nil {
		return errors.New("ns_ip must be an IPv4 address")
	}
	if c.HostIP.Equal(c.NSIP) {
		return errors.New("host_ip and ns_ip must differ")
	}
	if c.PrefixLen < 8 || c.PrefixLen > 30 {
		return fmt.Errorf("prefix_len %d out of range (8-30)", c.PrefixLen)
	}

	// Both ends must sit in the same subnet, or the namespace's default route to
	// HostIP is not directly connected and the topology silently stops working.
	mask := net.CIDRMask(c.PrefixLen, 32)
	if !c.HostIP.Mask(mask).Equal(c.NSIP.Mask(mask)) {
		return fmt.Errorf("host_ip %s and ns_ip %s are not in the same /%d", c.HostIP, c.NSIP, c.PrefixLen)
	}

	for _, p := range []struct {
		name string
		val  int
	}{
		{"http_port", c.HTTPPort},
		{"https_port", c.HTTPSPort},
		{"dns_port", c.DNSPort},
	} {
		// Ports must stay above 1024 so the proxy runs as an unprivileged user
		// service with no capability to bind low ports (PRD section 18).
		if p.val <= 1024 || p.val > 65535 {
			return fmt.Errorf("%s %d must be in 1025-65535 so the proxy needs no privileges", p.name, p.val)
		}
	}
	if c.HTTPPort == c.HTTPSPort || c.HTTPPort == c.DNSPort || c.HTTPSPort == c.DNSPort {
		return errors.New("http_port, https_port and dns_port must all differ")
	}
	return nil
}

// Subnet returns the point-to-point network shared by both veth ends.
func (c Config) Subnet() *net.IPNet {
	mask := net.CIDRMask(c.PrefixLen, 32)
	return &net.IPNet{IP: c.HostIP.Mask(mask), Mask: mask}
}

// NSPath is the bind-mounted namespace handle created by `ip netns add`. This is
// the path netjail-enter opens; it is derived here so no other package spells it out.
func (c Config) NSPath() string {
	return "/run/netns/" + c.Namespace
}

// HostAddr formats host:port for one of the proxy listeners.
func (c Config) HostAddr(port int) string {
	return net.JoinHostPort(c.HostIP.String(), strconv.Itoa(port))
}

// ResolvConfDir is the directory `ip netns exec` bind-mounts over /etc/resolv.conf
// for processes inside the namespace. This is the one filesystem difference
// between a sandboxed process and an ordinary one.
func (c Config) ResolvConfDir() string {
	return "/etc/netns/" + c.Namespace
}
