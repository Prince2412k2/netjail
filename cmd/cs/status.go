package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"github.com/gateway/netjail/internal/check"
	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/netns"
	"github.com/gateway/netjail/internal/ui"
)

func cmdStatus(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "cs status: unexpected argument %q\n", args[0])
		return 2
	}

	cfg, err := netconf.Load(netconf.DefaultPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cs status:", err)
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
	report("proxy", "ready", "down", cfg.HostAddr(cfg.HTTPSPort)+" (arrives in M2)", proxyUp)

	// Policy and CA land in M2/M3. They are listed now so the shape of the output
	// does not change later, and so it is visible that they are not yet in play.
	out.StatusLine("policy", "pending", "not implemented until M2", true)
	caOK := caCertPath() != ""
	report("CA", "configured", "absent", "not implemented until M3", caOK)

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
