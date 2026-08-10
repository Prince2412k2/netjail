// Command netsetup builds and destroys the containment namespace. It is the only
// privileged component in the system and is invoked once at boot by the
// netjail-net.service system unit, never in the hot path of a sandbox
// launch.
//
//	netsetup up      create the namespace, veth, addressing and both rulesets
//	netsetup down    remove everything it created (idempotent)
//	netsetup verify  report containment state without changing anything
//	netsetup render  print the rulesets to stdout without applying (no root)
package main

import (
	"fmt"
	"os"

	"github.com/gateway/netjail/internal/check"
	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/nsfirewall"
	"github.com/gateway/netjail/internal/nssetup"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) < 1 {
		usage()
		return 2
	}

	cfg, err := netconf.Load(netconf.DefaultPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netsetup:", err)
		return 2
	}

	switch args[0] {
	case "up":
		if err := nssetup.Up(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "netsetup:", err)
			// A failed setup must not leave a half-built namespace behind: one
			// that can route but cannot filter is the only genuinely dangerous
			// state, so tear down rather than leave it for someone to find.
			if derr := nssetup.Down(cfg); derr != nil {
				fmt.Fprintln(os.Stderr, "netsetup: cleanup after failure:", derr)
			}
			return 1
		}
		// Prove the result rather than assume it. Running as root, this is the one
		// moment the nftables inspections are available, so they run here even
		// though an unprivileged `netjail run` cannot repeat them.
		if err := firstError(check.Fast(cfg, nil), check.Privileged(cfg)); err != nil {
			fmt.Fprintln(os.Stderr, "netsetup: setup completed but containment did not verify:", err)
			if derr := nssetup.Down(cfg); derr != nil {
				fmt.Fprintln(os.Stderr, "netsetup: cleanup after failed verification:", derr)
			}
			return 1
		}
		fmt.Printf("namespace %s is up and contained\n", cfg.Namespace)
		return 0

	case "down":
		if err := nssetup.Down(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "netsetup:", err)
			return 1
		}
		fmt.Printf("namespace %s removed\n", cfg.Namespace)
		return 0

	case "verify":
		if err := firstError(check.Fast(cfg, nil), check.Privileged(cfg)); err != nil {
			fmt.Fprintln(os.Stderr, "netsetup: NOT contained:", err)
			return 1
		}
		fmt.Println("contained")
		return 0

	case "render":
		fmt.Println("# --- inside namespace " + cfg.Namespace + " ---")
		fmt.Println(nsfirewall.RenderNS(cfg))
		fmt.Println("# --- host ---")
		fmt.Println(nsfirewall.RenderHost(cfg))
		return 0

	default:
		usage()
		return 2
	}
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: netsetup <up|down|verify|render>

  up      create the namespace, veth pair, addressing and nftables rules
  down    remove everything (idempotent; safe to run at any time)
  verify  check containment without changing anything
  render  print the nftables rulesets without applying them (no root needed)

Configuration is read from `+netconf.DefaultPath+`, which is optional.
`)
}
