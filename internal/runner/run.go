package runner

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/ipc"
)

// setupClient is the slice of *ipc.Client that `run`/`observe` need. Defined here (not
// in internal/ipc) so tests can inject a fake without touching the ipc package.
type setupClient interface {
	Setup(api.SetupRequest) (api.SetupResponse, error)
	Close() error
}

// pingFunc is ipc.Ping, overridable in tests.
var pingFunc = ipc.Ping

// dialFunc is ipc.Dial, overridable in tests (returns the setupClient interface).
var dialFunc = func(path string) (setupClient, error) { return ipc.Dial(path) }

// execFunc is syscall.Exec, overridable in tests since the real call never returns.
var execFunc = syscall.Exec

// titleEscape returns the OSC 0 escape that sets the terminal title/tab indicator
// (FR-014). Best-effort: once we exec, the process image is replaced and there is no
// deferred restore — the target (or the shell, on exit) owns the title from then on.
func titleEscape(label string) string {
	return fmt.Sprintf("\033]0;[netjail] %s\007", label)
}

// resolveExecArgv resolves target[0] on PATH and returns the path to exec plus the argv
// to pass (argv[0] stays as the user typed it, per normal exec conventions). Split out
// from the actual syscall.Exec call so it's unit-testable.
func resolveExecArgv(target []string) (path string, argv []string, err error) {
	path, err = exec.LookPath(target[0])
	if err != nil {
		return "", nil, fmt.Errorf("netjail: resolving %q: %w", target[0], err)
	}
	return path, target, nil
}

// preflightAndSetup runs the daemon-reachability check and the setup request shared by
// `run` and `observe`. On any failure it prints an actionable message to stderr and
// returns ok=false; the caller must not start the target.
func preflightAndSetup(stderr io.Writer, pol api.Policy, binary string, mode api.RunMode, logPath string) (client setupClient, resp api.SetupResponse, ok bool) {
	sock := SocketPath()

	// FR-003 / SC-009: never start a target if the daemon isn't reachable.
	if err := pingFunc(sock); err != nil {
		fmt.Fprintln(stderr, err)
		return nil, api.SetupResponse{}, false
	}

	client, err := dialFunc(sock)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, api.SetupResponse{}, false
	}

	resp, err = client.Setup(api.SetupRequest{Policy: pol, Binary: binary, Mode: mode, LogPath: logPath})
	if err != nil {
		fmt.Fprintln(stderr, "netjail: setup failed:", err)
		client.Close()
		return nil, api.SetupResponse{}, false
	}
	if resp.Err != "" {
		fmt.Fprintln(stderr, "netjail: setup failed:", resp.Err)
		client.Close()
		return nil, api.SetupResponse{}, false
	}
	return client, resp, true
}

// RunCmd implements `netjail run`. On success it execs the target and never returns
// (FR-001a: the CLI process becomes the target, same PID, no wrapper). It only returns
// an exit code on a failure that happens before exec.
func RunCmd(args []string, stderr io.Writer) int {
	flags, target, err := ParseRunFlags(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	pol, err := BuildPolicy(flags.Allow, flags.Policy, flags.Profile)
	if err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 2
	}

	client, _, ok := preflightAndSetup(stderr, pol, target[0], api.ModeEnforce, flags.Log)
	if !ok {
		return 1
	}
	client.Close() // nothing left to do over the socket before exec

	path, argv, err := resolveExecArgv(target)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	fmt.Fprint(stderr, titleEscape(strings.Join(target, " ")))

	// FR-017: os.Environ() carries the invoking user's full environment through exec.
	if err := execFunc(path, argv, os.Environ()); err != nil {
		fmt.Fprintln(stderr, "netjail: exec failed:", err)
		return 1
	}
	return 0 // unreachable on a real exec; kept so the function type-checks
}
