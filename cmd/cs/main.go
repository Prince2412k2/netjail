// Command cs launches processes inside the containment namespace and reports on
// the state of the sandbox.
//
// It is unprivileged. The only privileged step in a launch is netjail-enter, which
// carries a file capability and is exec'd; cs itself never needs root and never
// creates root-owned files.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}

	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "run":
		os.Exit(cmdRun(args))
	case "shell":
		os.Exit(cmdShell(args))
	case "some-cli":
		// Sugar for the common case. Everything after `some-cli` goes to an AI coding agent
		// untouched — `netjail run some-cli --resume`, `netjail run some-cli -c`, `netjail run some-cli --model opus`
		// all behave exactly as the bare command would. cs's own flags are not
		// accepted here for that reason; use `netjail run --no-tint some-cli ...` if you
		// need them.
		os.Exit(cmdRun(append([]string{"some-cli"}, args...)))
	case "logs":
		os.Exit(cmdLogs(args))
	case "check":
		os.Exit(cmdCheck(args))
	case "status":
		os.Exit(cmdStatus(args))
	case "setup-ca":
		os.Exit(cmdSetupCA(args))
	case "install":
		os.Exit(cmdInstall(args))
	case "policy":
		os.Exit(cmdPolicy(args))
	case "__probe":
		// Internal: run by netjail check from inside the namespace via netjail-enter. Not
		// listed in usage because it is not a user-facing command.
		os.Exit(cmdProbe(args))
	case "help", "-h", "--help":
		usage(os.Stdout)
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "cs: unknown command %q\n\n", cmd)
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `cs — run a command with only its network isolated

usage:
  netjail run some-cli [args...]      run an AI coding agent inside the sandbox; all arguments are
                           passed straight through (--resume, -c, --model, ...)
  netjail run <command> [args]  run any command inside the sandbox
  netjail shell                 start a sandboxed interactive shell
  netjail logs [--verbose|--json]
                           watch requests live
  netjail check [--full]        verify containment
  netjail status                show sandbox state
  netjail setup-ca [--rotate]   create the local CA used to filter HTTPS paths
  netjail install               write a default policy and start the proxy service

The sandboxed process keeps your filesystem, working directory, HOME, user,
binaries and environment. Only its networking is restricted: every child
process it spawns is contained too, automatically.

flags for run/shell (before the command):
  --no-tint     do not tint the terminal background
  --no-title    do not set the terminal window title

  netjail run some-cli passes everything through to an AI coding agent, so use
  "netjail run --no-tint some-cli ..." if you need these with it.
`)
}

// resolveEnterPath finds the netjail-enter helper.
//
// The installed location is checked first so that a stray development build in
// the working tree cannot shadow the audited, capability-bearing binary. The
// sibling lookup exists only so the tree can be tested before installation.
func resolveEnterPath() (string, error) {
	const installed = "/usr/libexec/netjail/netjail-enter"

	candidates := []string{installed}
	if override := os.Getenv("CS_ENTER"); override != "" {
		// Explicit override wins, for development. It is an environment variable
		// read by cs, never by netjail-enter, so it cannot influence which namespace
		// the privileged binary joins.
		candidates = []string{override, installed}
	}
	if self, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(self), "netjail-enter"))
	}

	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("cs: cannot find netjail-enter (looked in %s)", strings.Join(candidates, ", "))
}
