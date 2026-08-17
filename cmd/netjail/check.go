package main

import (
	"fmt"
	"os"

	"github.com/gateway/netjail/internal/check"
	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/ui"
)

func cmdCheck(args []string) int {
	fast := false
	for _, a := range args {
		switch a {
		case "--fast":
			fast = true
		case "--full":
			fast = false
		default:
			fmt.Fprintf(os.Stderr, "netjail check: unknown flag %q\n", a)
			return 2
		}
	}

	cfg, err := netconf.Load(netconf.DefaultPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netjail check:", err)
		return 2
	}

	// Build the probe first: Fast relies on it for live evidence.
	var probe check.ProbeFunc
	if enter, err := resolveEnterPath(); err == nil {
		if self, err := os.Executable(); err == nil {
			probe = runProbe(enter, self)
		}
	}

	if fast {
		if err := check.Fast(cfg, probe); err != nil {
			fmt.Fprintln(os.Stderr, "NOT contained:", err)
			return 1
		}
		fmt.Println("contained")
		return 0
	}

	results := check.Full(cfg, probe)
	out := ui.New(os.Stdout)

	var failed, skipped int
	for _, r := range results {
		switch r.Status {
		case check.Fail:
			failed++
		case check.Skip:
			skipped++
		}
		out.CheckLine(r.Name, r.Status.String(), r.Detail)
	}

	fmt.Println()
	switch {
	case failed > 0:
		out.Bad(fmt.Sprintf("%d of %d checks FAILED — do not trust this sandbox", failed, len(results)))
		return 1
	case skipped > 0:
		out.Warn(fmt.Sprintf("all runnable checks passed; %d could not run", skipped))
		if os.Geteuid() != 0 {
			out.Warn("some checks read the nftables ruleset — run `sudo netjail check` for those")
		}
		return 0
	default:
		out.Good("all checks passed")
		return 0
	}
}
