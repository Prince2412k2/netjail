package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gateway/netjail/internal/check"
	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/netns"
	"github.com/gateway/netjail/internal/shellenv"
	"github.com/gateway/netjail/internal/userdirs"
)

// launchFlags are the flags shared by run and shell.
type launchFlags struct {
	opts shellenv.Options
	rest []string
}

// parseLaunchFlags pulls the known flags off the front of args and returns the
// remainder untouched. Parsing stops at the first non-flag argument so that
// `netjail run curl --no-tint https://…` passes --no-tint to curl, where it belongs.
func parseLaunchFlags(args []string) launchFlags {
	var f launchFlags
	i := 0
	for ; i < len(args); i++ {
		switch args[i] {
		case "--no-tint":
			f.opts.NoTint = true
		case "--no-title":
			f.opts.NoTitle = true
		case "--":
			i++
			f.rest = args[i:]
			return f
		default:
			f.rest = args[i:]
			return f
		}
	}
	f.rest = args[i:]
	return f
}

func cmdRun(args []string) int {
	f := parseLaunchFlags(args)
	if len(f.rest) == 0 {
		fmt.Fprintln(os.Stderr, "netjail run: need a command to run")
		return 2
	}
	f.opts.Label = f.rest[0]
	return launch(f.rest, f.opts, nil)
}

func cmdShell(args []string) int {
	f := parseLaunchFlags(args)

	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/bash"
	}
	if f.opts.Label == "" {
		f.opts.Label = filepath.Base(shell)
	}

	kind := shellenv.DetectShell(shell)

	dir, err := shellenv.RuntimeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "netjail shell:", err)
		return 1
	}

	// The generated rc file sources the user's own startup files first, so a
	// sandboxed shell has the same aliases, functions, prompt and PATH as a normal
	// one. The only additions are the [sandbox] prompt prefix and the exit trap
	// that restores the terminal background.
	_, extraArgv, extraEnv, err := shellenv.RCFile(dir, kind, f.opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netjail shell:", err)
		return 1
	}

	// argv[0] stays the bare shell name so the shell starts interactive and
	// non-login, which is what reads ~/.bashrc — the same as opening a new
	// terminal tab.
	argv := append([]string{shell}, extraArgv...)
	argv = append(argv, f.rest...)
	return launch(argv, f.opts, extraEnv)
}

// launch is the single path into the sandbox, shared by run, shell and some-cli.
func launch(argv []string, opts shellenv.Options, extraEnv []string) int {
	cfg, err := netconf.Load(netconf.DefaultPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netjail:", err)
		return 1
	}

	// Refuse to nest. Re-entering a namespace we are already in would succeed but
	// would double the prompt marker and mislead about what is happening.
	if netns.InNamespace(cfg.NSPath()) {
		fmt.Fprintln(os.Stderr, "netjail: already inside the sandbox; run the command directly")
		return 1
	}

	enter, err := resolveEnterPath()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	// Preflight. Nothing is executed until containment is observed — not asserted:
	// the probe makes a real connection attempt from inside the namespace and
	// requires it to fail. There is no flag to skip this, because a launch that
	// cannot verify its own containment is exactly the launch that must not happen.
	//
	// The cost is one short-lived process, and it is cheap in the case that
	// matters: a default-drop output chain rejects the connect with EPERM
	// immediately rather than letting it time out.
	if self, err := os.Executable(); err == nil {
		err = check.Fast(cfg, runProbe(enter, self))
		if err != nil {
			fmt.Fprintf(os.Stderr, "netjail: refusing to launch — containment not verified\n     %v\n", err)
			fmt.Fprintln(os.Stderr, "     run `netjail check` for detail")
			return 1
		}
	} else {
		fmt.Fprintln(os.Stderr, "netjail: refusing to launch — cannot locate own binary to run the containment probe")
		return 1
	}

	env := shellenv.Env(os.Environ(), cfg, caBundlePath(), caCertPath())
	env = append(env, extraEnv...)

	// Indicators go out before the exec, since after it this process no longer
	// exists. The background tint is restored by the shell's exit trap; for a
	// non-shell command the terminal keeps it until the next sandboxed shell exits
	// or the user opens a new tab, which is an acceptable cost for an indicator
	// that survives full-screen TUIs.
	if s := shellenv.Title(opts); s != "" {
		fmt.Fprint(os.Stderr, s)
	}
	if s := shellenv.Tint(opts); s != "" {
		fmt.Fprint(os.Stderr, s)
	}

	full := append([]string{enter}, argv...)
	if err := syscall.Exec(enter, full, env); err != nil {
		fmt.Fprintf(os.Stderr, "netjail: exec %s: %v\n", enter, err)
		return 1
	}
	return 0 // unreachable on a successful exec
}

// invokingCredential returns the credentials of the person who ran the command
// when the process has been elevated, and nil when it has not.
//
// Everything it needs comes from sudo's own variables. Trusting them is safe here
// because this only ever *reduces* privilege: the worst a forged value achieves is
// running the probe as a less privileged user, which is the direction we want.
func invokingCredential() (*syscall.Credential, string) {
	if os.Geteuid() != 0 {
		return nil, ""
	}
	uidStr, gidStr := os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID")
	if uidStr == "" || gidStr == "" {
		return nil, ""
	}
	uid, err := strconv.Atoi(uidStr)
	if err != nil || uid == 0 {
		return nil, ""
	}
	gid, err := strconv.Atoi(gidStr)
	if err != nil {
		return nil, ""
	}

	home := ""
	if u, err := user.LookupId(uidStr); err == nil {
		home = u.HomeDir
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, home
}

// caBundlePath and caCertPath return the CA files if they exist. They do not exist
// until the CA is generated in M3, and returning "" for a missing file is
// deliberate: pointing a tool at a nonexistent bundle would break TLS verification
// outright rather than leaving it at the system default.
func caBundlePath() string { return existingPath("ca", "bundle.crt") }
func caCertPath() string   { return existingPath("ca", "ca.crt") }

func existingPath(parts ...string) string {
	dir, err := userdirs.ConfigDir()
	if err != nil {
		return ""
	}
	p := filepath.Join(append([]string{dir}, parts...)...)
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// runProbe executes netjail's own hidden __probe subcommand inside the namespace and
// returns its exit code. It is how `netjail check` performs live egress tests without
// needing root: netjail-enter supplies the namespace, and the probe is this same
// binary, so there is no extra tool to install.
func runProbe(enter, self string) check.ProbeFunc {
	return func(argv []string, timeout time.Duration) (int, string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
		defer cancel()

		full := append([]string{self}, argv...)
		cmd := exec.CommandContext(ctx, enter, full...)

		// Hand the resolved CA bundle down rather than letting the probe derive it.
		// This process already resolved it correctly; the probe is two execs away
		// and a difference in environment there is invisible until TLS fails.
		cmd.Env = os.Environ()
		if b := caBundlePath(); b != "" {
			cmd.Env = append(cmd.Env, probeBundleEnv+"="+b)
		}

		// Under sudo, run the probe as the invoking user rather than as root.
		//
		// Two reasons, and the first is the important one. A sandboxed process is
		// never root, so a probe running as root is not measuring what anyone
		// actually experiences — it has a different home directory, a different
		// trust configuration, and different filesystem access. Second, it is where
		// `sudo netjail check` went wrong: the request checks failed TLS verification
		// while the same checks passed unprivileged, because root resolved trust
		// differently somewhere along a chain two execs long.
		//
		// netjail-enter carries a file capability, which is granted on exec regardless of
		// uid, so dropping to the user here does not stop it entering the namespace.
		if cred, home := invokingCredential(); cred != nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
			if home != "" {
				cmd.Env = append(cmd.Env, "HOME="+home)
			}
		}
		var stderr strings.Builder
		cmd.Stderr = &stderr

		err := cmd.Run()
		out := stderr.String()
		if err == nil {
			return 0, out, nil
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			// The exit code is the finding; stderr explains it.
			return ee.ExitCode(), out, nil
		}
		return 0, out, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
}
