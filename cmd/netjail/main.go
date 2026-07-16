// Command netjail is the unprivileged NetJail CLI: run, observe, validate, ps. Thin
// arg dispatch only; all logic lives in internal/runner.
package main

import (
	"fmt"
	"os"

	"github.com/gateway/netjail/internal/runner"
)

const usage = `usage:
  netjail run [--allow entry]... [--policy file] [--log path] -- <cmd> [args...]
  netjail observe [--log path] -- <cmd> [args...]
  netjail validate <policy-file>
  netjail ps
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	switch os.Args[1] {
	case "run":
		os.Exit(runner.RunCmd(os.Args[2:], os.Stderr))
	case "observe":
		os.Exit(runner.ObserveCmd(os.Args[2:], os.Stdout, os.Stderr))
	case "validate":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: netjail validate <policy-file>")
			os.Exit(2)
		}
		code, err := runner.ValidateCmd(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "netjail: validate:", err)
		} else {
			fmt.Println("ok")
		}
		os.Exit(code)
	case "ps":
		os.Exit(runner.PSCmd(os.Stdout, os.Stderr))
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}
