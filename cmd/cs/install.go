package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/gateway/netjail/internal/csca"
	"github.com/gateway/netjail/internal/cspolicy"
	"github.com/gateway/netjail/internal/ui"
	"github.com/gateway/netjail/internal/userdirs"
)

// defaultPolicy is deliberately small. It covers what an AI coding agent itself needs and
// nothing else; every addition is a channel the sandboxed process can also use, so
// the starting point should be uncomfortable rather than convenient.
//
// The two blocked paths are an AI coding agent's telemetry endpoints, which is the case
// that motivated path filtering in the first place.
const defaultPolicy = `{
  "whitelist": [
    "api.anthropic.com:443",
    "downloads.example.com:443",
    "registry.npmjs.org:443",
    "github.com:443",
    "api.github.com:443",
    "*.githubusercontent.com:443"
  ],
  "blocked_paths": [
    { "host": "api.anthropic.com", "path_prefix": "/api/event_logging" },
    { "host": "api.anthropic.com", "path_prefix": "/api/telemetry/metrics" }
  ]
}
`

// configDir delegates to userdirs so that a command run with sudo still reads and
// writes the invoking user's configuration rather than root's.
func configDir() (string, error) {
	return userdirs.ConfigDir()
}

func cmdInstall(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "netjail install: unexpected argument %q\n", args[0])
		return 2
	}

	dir, err := configDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "netjail install: creating %s: %v\n", dir, err)
		return 1
	}

	out := ui.New(os.Stdout)

	// Never clobber an edited policy: it is the operator's file, and overwriting it
	// would silently widen or narrow what the sandbox permits.
	policyPath := filepath.Join(dir, "policy.json")
	switch _, err := os.Stat(policyPath); {
	case err == nil:
		out.Good("policy      kept existing " + policyPath)
	case errors.Is(err, os.ErrNotExist):
		if err := os.WriteFile(policyPath, []byte(defaultPolicy), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "netjail install: writing %s: %v\n", policyPath, err)
			return 1
		}
		out.Good("policy      wrote " + policyPath)
	default:
		fmt.Fprintf(os.Stderr, "netjail install: %v\n", err)
		return 1
	}

	caDir := filepath.Join(dir, "ca")
	if csca.Exists(caDir) {
		out.Good("CA          kept existing " + caDir)
	} else {
		if err := csca.Generate(caDir); err != nil {
			fmt.Fprintln(os.Stderr, "netjail install:", err)
			return 1
		}
		out.Good("CA          generated in " + caDir)
	}

	// The policy and the CA are the parts that matter, and they are already in
	// place by here. If only the service failed to start, report what succeeded
	// rather than exiting with no summary and leaving the operator unsure whether
	// to re-run this or fix something else.
	serviceErr := installUserUnit()
	if serviceErr != nil {
		out.Bad("service     NOT started: " + serviceErr.Error())
		fmt.Println()
		fmt.Println("the policy and CA are ready; only the proxy service needs attention.")
		return 1
	}
	out.Good("service     netjail-proxy enabled")

	fmt.Println()
	fmt.Println("next:")
	fmt.Println("  netjail check          verify containment")
	fmt.Println("  netjail run some-cli         run an AI coding agent sandboxed")
	fmt.Println("  netjail logs           watch what it reaches for")
	return 0
}

// userUnit is written at install time rather than shipped in /etc, because it is a
// per-user service and belongs in the user's own systemd directory.
const userUnit = `[Unit]
Description=netjail filtering proxy
Documentation=man:cs(1)
After=default.target

[Service]
ExecStart=%s

# Restarting matters at boot: the user manager may start this before the system
# unit has created the veth, so the first few binds legitimately fail. The limits
# allow roughly a minute of retries, which is long enough for that race and short
# enough that a genuine misconfiguration stops rather than spinning.
Restart=on-failure
RestartSec=3
StartLimitIntervalSec=300
StartLimitBurst=20

# Only sandboxing a *user* manager can actually apply. The tempting extras —
# PrivateDevices, ProtectKernelTunables, ProtectControlGroups — all imply
# capability-bounding-set changes that need CAP_SETPCAP, which an unprivileged
# systemd --user does not have; including them fails the unit outright with
# status=218/CAPABILITIES before ExecStart is ever reached.
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
MemoryMax=512M

[Install]
WantedBy=default.target
`

func installUserUnit() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", unitDir, err)
	}

	csd, err := findCSD()
	if err != nil {
		return err
	}

	path := filepath.Join(unitDir, "netjail-proxy.service")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(userUnit, csd)), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}

	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("wrote %s but systemctl is unavailable; start %s yourself", path, csd)
	}
	for _, argv := range [][]string{
		{"--user", "daemon-reload"},
		{"--user", "enable", "--now", "netjail-proxy"},
	} {
		cmd := exec.Command("systemctl", argv...)
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("systemctl %v: %w", argv, err)
		}
	}
	return nil
}

// findCSD locates the proxy binary. The installed path wins so that a stray build
// in a working tree cannot become the service a user runs indefinitely.
func findCSD() (string, error) {
	const installed = "/usr/bin/netjaild"
	candidates := []string{installed}
	if self, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(self), "netjaild"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("cannot find csd (looked in %v); run `sudo make install`", candidates)
}

func cmdSetupCA(args []string) int {
	rotate := false
	for _, a := range args {
		switch a {
		case "--rotate":
			rotate = true
		default:
			fmt.Fprintf(os.Stderr, "netjail setup-ca: unknown flag %q\n", a)
			return 2
		}
	}

	dir, err := configDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	caDir := filepath.Join(dir, "ca")

	if csca.Exists(caDir) && !rotate {
		fmt.Printf("a CA already exists in %s; pass --rotate to replace it\n", caDir)
		return 0
	}
	if err := csca.Generate(caDir); err != nil {
		fmt.Fprintln(os.Stderr, "netjail setup-ca:", err)
		return 1
	}

	fmt.Printf("CA written to %s\n", caDir)
	fmt.Println("the host trust store was not modified; trust is injected only into")
	fmt.Println("processes started by netjail run / netjail shell / netjail run some-cli")
	if rotate {
		fmt.Println()
		fmt.Println("restart the proxy to pick it up: systemctl --user restart netjail-proxy")
	}
	return 0
}

func cmdPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: netjail policy <show|validate|path|allow HOST:PORT>")
		return 2
	}

	dir, err := configDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	path := filepath.Join(dir, "policy.json")

	switch args[0] {
	case "path":
		fmt.Println(path)
		return 0

	case "show":
		body, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "netjail policy:", err)
			return 1
		}
		os.Stdout.Write(body)
		return 0

	case "validate":
		body, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "netjail policy:", err)
			return 1
		}
		p, err := cspolicy.Compile(body)
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid:", err)
			return 1
		}
		hosts, paths, version := p.Summary()
		fmt.Printf("valid: version=%s hosts=%d path-rules=%d\n", version, hosts, paths)
		for _, h := range p.Hosts() {
			fmt.Println("  " + h)
		}
		return 0

	case "allow":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: netjail policy allow HOST:PORT")
			return 2
		}
		if err := addHost(path, args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "netjail policy allow:", err)
			return 1
		}
		fmt.Printf("added %s; the proxy picks it up within a moment\n", args[1])
		return 0

	default:
		fmt.Fprintf(os.Stderr, "netjail policy: unknown subcommand %q\n", args[0])
		return 2
	}
}

// addHost appends an entry to the whitelist.
//
// The result is validated before it replaces the file, and written via a temporary
// file and a rename, so a policy on disk is always a complete and valid one — the
// watcher can never observe a half-written file, and a mistake here cannot leave
// the operator with no policy at all.
func addHost(path, entry string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := cspolicy.Compile(body); err != nil {
		return fmt.Errorf("the existing policy is invalid, fix it first: %w", err)
	}

	// Textual insertion rather than decode-and-re-encode, so comments, ordering and
	// formatting the operator chose all survive.
	marker := `"whitelist": [`
	i := indexOfAny(string(body), marker, `"whitelist":[`)
	if i < 0 {
		return errors.New(`could not find a "whitelist" array to add to`)
	}
	insertAt := i + len(marker)
	if string(body[i:i+len(`"whitelist":[`)]) == `"whitelist":[` {
		insertAt = i + len(`"whitelist":[`)
	}
	updated := string(body[:insertAt]) + "\n    " + fmt.Sprintf("%q,", entry) + string(body[insertAt:])

	if _, err := cspolicy.Compile([]byte(updated)); err != nil {
		return fmt.Errorf("the result would be invalid, leaving the policy untouched: %w", err)
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(updated), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func indexOfAny(s string, needles ...string) int {
	for _, n := range needles {
		if i := indexOf(s, n); i >= 0 {
			return i
		}
	}
	return -1
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
