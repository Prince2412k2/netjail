package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/gateway/netjail/internal/check"
	"github.com/gateway/netjail/internal/csca"
	"github.com/gateway/netjail/internal/cspolicy"
	"github.com/gateway/netjail/internal/events"
	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/netns"
	"github.com/gateway/netjail/internal/shellenv"
	"github.com/gateway/netjail/internal/ui"
)

func cmdStatus(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "netjail status: unexpected argument %q\n", args[0])
		return 2
	}

	cfg, err := netconf.Load(netconf.DefaultPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netjail status:", err)
		return 2
	}

	out := ui.New(os.Stdout)
	healthy := true
	report := func(label, good, bad, detail string, ok bool) {
		if !ok {
			healthy = false
			out.StatusLine(label, bad, detail, false)
			return
		}
		out.StatusLine(label, good, detail, true)
	}

	nsUp := netns.Exists(cfg.NSPath())
	report("namespace", "ready", "missing", cfg.Namespace, nsUp)

	// Containment is reported as a single line because it is a single question:
	// either every layer holds or the sandbox should not be used.
	var probe check.ProbeFunc
	if enter, err := resolveEnterPath(); err == nil {
		if self, err := os.Executable(); err == nil {
			probe = runProbe(enter, self)
		}
	}
	containErr := check.Fast(cfg, probe)
	report("firewall", "enforced", "NOT enforced", detailOf(containErr), containErr == nil)
	report("direct egress", "unavailable", "POSSIBLE", "", containErr == nil)

	proxyUp := dialable(cfg.HostAddr(cfg.HTTPSPort))
	report("proxy", "ready", "down", cfg.HostAddr(cfg.HTTPSPort), proxyUp)

	// The policy is read from disk rather than asked of the daemon: netjail status must
	// work whether or not the proxy is running, and a policy that will not compile
	// is exactly what you want to be told about when the proxy is down.
	if dir, err := configDir(); err != nil {
		report("policy", "", "unknown", err.Error(), false)
	} else if body, err := os.ReadFile(filepath.Join(dir, "policy.json")); err != nil {
		report("policy", "", "MISSING", "no policy file means deny-all: "+err.Error(), false)
	} else if pol, err := cspolicy.Compile(body); err != nil {
		report("policy", "", "INVALID", err.Error(), false)
	} else {
		hosts, paths, version := pol.Summary()
		out.StatusLine("policy", "loaded", fmt.Sprintf("%d hosts, %d path rules", hosts, paths), true)
		out.StatusLine("policy version", version, filepath.Join(dir, "policy.json"), true)
	}

	if dir, err := configDir(); err == nil {
		caDir := filepath.Join(dir, "ca")
		if ca, err := csca.Load(caDir); err != nil {
			report("CA", "", "absent", "https paths cannot be filtered; run: netjail setup-ca", false)
		} else {
			out.StatusLine("CA", "configured", "expires "+ca.NotAfter().Format(time.DateOnly), true)
		}
	}

	if dir, err := shellenv.RuntimeDir(); err == nil {
		out.StatusLine("events", "", events.SocketPath(dir), true)
	}

	if netns.InNamespace(cfg.NSPath()) {
		fmt.Println()
		out.Warn("this shell is itself inside the sandbox")
	}

	if !healthy {
		return 1
	}
	return 0
}

func detailOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// dialable reports whether something is listening. A refused connection is a
// definite "no listener"; anything else is treated as down too, since the only
// useful answer here is whether traffic would be served.
func dialable(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
