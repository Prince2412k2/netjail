// Package nssetup creates and destroys the persistent containment namespace: the
// netns itself, the veth pair, the addressing, the sysctls that stop the host
// routing for it, and both nftables rulesets.
//
// This is the only package that requires root, and it is invoked once at boot by
// a systemd system unit rather than on every sandbox launch. Nothing here runs in
// the hot path.
//
// Ordering is a correctness requirement, not a style choice. Containment rules are
// installed *before* the interfaces come up and before the default route exists,
// so that there is no instant at which the namespace can route but cannot filter.
// A crash midway through Up therefore leaves a namespace that is over-restricted,
// never one that leaks.
package nssetup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/nsfirewall"
)

const cmdTimeout = 15 * time.Second

// Up builds the namespace from nothing. It begins by tearing down whatever it
// finds, so a partial setup left by a crash or a killed unit self-heals on the
// next run rather than requiring manual cleanup.
func Up(c netconf.Config) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("nssetup: %w", err)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("nssetup: must run as root (try: sudo systemctl start netjail-net)")
	}

	// Idempotence: clear any leftovers before building. Errors are ignored because
	// the common case is that nothing exists yet.
	_ = Down(c)

	if err := run("ip", "netns", "add", c.Namespace); err != nil {
		return err
	}

	if err := run("ip", "link", "add", c.HostIf, "type", "veth", "peer", "name", c.NSIf); err != nil {
		return fmt.Errorf("%w (is %s already in use?)", err, c.HostIf)
	}
	if err := run("ip", "link", "set", c.NSIf, "netns", c.Namespace); err != nil {
		return err
	}

	// Host-side sysctls, set while the link is still down. Per-interface
	// forwarding is what stops the host routing the namespace's packets onward
	// even when a global net.ipv4.ip_forward=1 is present, which it will be on any
	// workstation that has ever run Docker.
	// IPv6 is disabled best-effort: if the kernel has IPv6 compiled out or
	// disabled at boot the sysctl does not exist, and its absence means there is
	// nothing to turn off. Failing setup over it would be refusing to build a
	// namespace because it is already safer than we asked for.
	optional("sysctl", "-qw", "net.ipv6.conf."+c.HostIf+".disable_ipv6=1")

	for key, val := range map[string]string{
		"net.ipv4.conf." + c.HostIf + ".forwarding":       "0",
		"net.ipv4.conf." + c.HostIf + ".rp_filter":        "1",
		"net.ipv4.conf." + c.HostIf + ".proxy_arp":        "0",
		"net.ipv4.conf." + c.HostIf + ".accept_redirects": "0",
		"net.ipv4.conf." + c.HostIf + ".send_redirects":   "0",
	} {
		if err := run("sysctl", "-qw", key+"="+val); err != nil {
			return err
		}
	}

	// Host containment rules go in before any interface is up, so the drop path
	// exists before a packet can possibly traverse it.
	if err := nsfirewall.ApplyHost(c); err != nil {
		return err
	}

	if err := run("ip", "addr", "add", fmt.Sprintf("%s/%d", c.HostIP, c.PrefixLen), "dev", c.HostIf); err != nil {
		return err
	}
	if err := run("ip", "link", "set", c.HostIf, "up"); err != nil {
		return err
	}

	// Namespace side. IPv6 is disabled outright rather than firewalled: with no
	// address and no route there is nothing for link-local or SLAAC to build on.
	for _, key := range []string{
		"net.ipv6.conf.all.disable_ipv6",
		"net.ipv6.conf.default.disable_ipv6",
	} {
		optional("ip", "netns", "exec", c.Namespace, "sysctl", "-qw", key+"=1")
	}
	if err := run("ip", "-n", c.Namespace, "addr", "add", fmt.Sprintf("%s/%d", c.NSIP, c.PrefixLen), "dev", c.NSIf); err != nil {
		return err
	}

	// Namespace rules before the link comes up and before the default route
	// exists. This is the ordering guarantee described in the package comment.
	if err := nsfirewall.ApplyNS(c); err != nil {
		return err
	}

	if err := run("ip", "-n", c.Namespace, "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := run("ip", "-n", c.Namespace, "link", "set", c.NSIf, "up"); err != nil {
		return err
	}
	if err := run("ip", "-n", c.Namespace, "route", "add", "default", "via", c.HostIP.String()); err != nil {
		return err
	}

	if err := writeResolvConf(c); err != nil {
		return err
	}
	return nil
}

// writeResolvConf installs the resolv.conf that `ip netns exec` bind-mounts over
// /etc/resolv.conf for processes inside the namespace. This is the only file a
// sandboxed process sees differently from an unsandboxed one.
//
// It points at the host veth address on port 53; the namespace nat rules redirect
// that to the proxy's unprivileged stub port. DNS is a convenience here, not a
// containment mechanism: every TCP connection is redirected to the proxy
// regardless of the address the client resolved.
func writeResolvConf(c netconf.Config) error {
	dir := c.ResolvConfDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("nssetup: creating %s: %w", dir, err)
	}
	body := fmt.Sprintf("# managed by netjail; do not edit\nnameserver %s\noptions edns0 trust-ad\n", c.HostIP)
	path := dir + "/resolv.conf"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return fmt.Errorf("nssetup: writing %s: %w", path, err)
	}
	return nil
}

// Down removes everything Up creates. Every step is idempotent and independent, so
// a failure in one does not prevent the others from running: leaving a namespace
// behind is a worse outcome than a noisy teardown.
func Down(c netconf.Config) error {
	var errs []string

	if err := nsfirewall.TeardownHost(); err != nil {
		errs = append(errs, err.Error())
	}
	// Deleting either veth end deletes the pair. Doing it before the namespace
	// keeps the host end from lingering if the namespace delete fails.
	if err := runIgnoreMissing("ip", "link", "del", c.HostIf); err != nil {
		errs = append(errs, err.Error())
	}
	if err := runIgnoreMissing("ip", "netns", "del", c.Namespace); err != nil {
		errs = append(errs, err.Error())
	}
	if err := os.RemoveAll(c.ResolvConfDir()); err != nil {
		errs = append(errs, fmt.Sprintf("removing %s: %v", c.ResolvConfDir(), err))
	}

	if len(errs) > 0 {
		return fmt.Errorf("nssetup: teardown incomplete: %s", strings.Join(errs, "; "))
	}
	return nil
}

// optional runs a command whose failure is not fatal, reporting it so a missing
// kernel feature is visible in the journal rather than silent.
func optional(argv ...string) {
	if err := run(argv...); err != nil {
		fmt.Fprintf(os.Stderr, "nssetup: optional step failed (continuing): %v\n", err)
	}
}

func run(argv ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nssetup: %s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// runIgnoreMissing treats "the thing is already gone" as success, which is what
// teardown wants from `ip link del` and `ip netns del`.
func runIgnoreMissing(argv ...string) error {
	err := run(argv...)
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	for _, ok := range []string{"cannot find", "no such file", "does not exist", "cannot remove"} {
		if strings.Contains(msg, ok) {
			return nil
		}
	}
	return err
}
