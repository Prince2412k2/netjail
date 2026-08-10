// Package watch implements `netjail watch -- <cmd>` (FR-204, FR-205): it runs a target
// blocked-and-logged (an observe-mode run, empty allow-set, full logging), tails the
// run's connection log live, and presents a bubbletea TUI of distinct attempted
// destinations. The operator selects a subset and saves it as a named profile without
// restarting the target. Unlike `run`, watch fork+waits the target rather than exec'ing
// it, so the TUI and save flow outlive the target.
package watch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/ipc"
	"github.com/gateway/netjail/internal/logevent"
	"github.com/gateway/netjail/internal/profile"
)

// defaultSocketPath mirrors internal/runner's constant (FR-002). Duplicated rather than
// imported so internal/watch stays decoupled from the runner package.
const defaultSocketPath = "/run/netjail/netjaild.sock"

// pollInterval bounds how quickly a newly-logged destination reaches the TUI. Kept well
// under the ~1s freshness requirement of FR-204.
const pollInterval = 300 * time.Millisecond

// termGrace is how long a quit waits for the target to exit after SIGTERM before it
// escalates to SIGKILL.
const termGrace = 2 * time.Second

func socketPath() string {
	if v := os.Getenv("NETJAIL_SOCKET"); v != "" {
		return v
	}
	return defaultSocketPath
}

// Run implements `netjail watch [--] <cmd> [args...]`. It returns a process exit code:
// 2 for a usage error, 1 for a setup/runtime failure (fail closed — no target is started
// unless the daemon confirmed the sandbox), 0 otherwise.
func Run(args []string, stdout, stderr io.Writer) int {
	target, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	// FR-204: watch is an observe-mode run — empty policy, everything blocked and logged.
	// Fail closed if the daemon is unreachable: never start the target unprotected.
	sock := socketPath()
	if err := ipc.Ping(sock); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	client, err := ipc.Dial(sock)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	resp, err := client.Setup(api.SetupRequest{Policy: api.Policy{}, Binary: target[0], Mode: api.ModeObserve})
	client.Close()
	if err != nil {
		fmt.Fprintln(stderr, "netjail watch: setup failed:", err)
		return 1
	}
	if resp.Err != "" {
		fmt.Fprintln(stderr, "netjail watch: setup failed:", resp.Err)
		return 1
	}

	logPath := resp.LogPath
	if logPath == "" {
		logPath = logevent.DefaultLogPath(os.Getpid())
	}

	cmd := exec.Command(target[0], target[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "netjail watch:", err)
		return 1
	}

	// One waiter reaps the target: it notifies the TUI when the target exits on its own
	// and delivers the exit result to whoever tears it down at quit time.
	waitCh := make(chan error, 1)

	save := func(name string, hosts []string) error {
		return profile.CreateFromAllow(name, hosts, api.Logging{DNS: true, Connections: true})
	}

	p := tea.NewProgram(NewModel(save), tea.WithOutput(stdout), tea.WithInput(os.Stdin))

	go func() {
		werr := cmd.Wait()
		p.Send(targetExitedMsg{})
		waitCh <- werr
	}()

	// Forward externally-delivered signals to the target. (Ctrl-C is read by the TUI as a
	// key in raw mode, not delivered as a signal, so it is handled in the model.)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	sigDone := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigCh:
				cmd.Process.Signal(s)
			case <-sigDone:
				return
			}
		}
	}()

	// Live feed: tail the JSONL log and push each new distinct destination into the TUI.
	ctx, cancel := context.WithCancel(context.Background())
	go tailDests(ctx, logPath, func(d Dest) { p.Send(DestMsg(d)) })

	finalModel, runErr := p.Run()

	cancel()
	signal.Stop(sigCh)
	close(sigDone)
	terminate(cmd, waitCh)

	if runErr != nil {
		fmt.Fprintln(stderr, "netjail watch:", runErr)
	}

	if m, ok := finalModel.(*Model); ok {
		printSummary(stdout, m.Saved())
	}
	return 0
}

// parseArgs accepts `[--] <cmd> [args...]`: the leading "--" is optional for watch. It
// returns the target argv, or an actionable error when no command is given.
func parseArgs(args []string) ([]string, error) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, errors.New("netjail watch: no target command given (usage: netjail watch [--] <cmd> [args...])")
	}
	return args, nil
}

// terminate stops the target (if still running) and reaps it, escalating from SIGTERM to
// SIGKILL after termGrace. waitCh carries the reaper goroutine's cmd.Wait result.
func terminate(cmd *exec.Cmd, waitCh <-chan error) {
	// A finished process makes Signal return an error, which is fine to ignore here.
	cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-waitCh:
	case <-time.After(termGrace):
		cmd.Process.Kill()
		<-waitCh
	}
}

// tailDests polls path from the start and feeds each newly-seen distinct destination to
// out until ctx is canceled. It advances its read offset only past complete (newline-
// terminated) lines, so a partially-written trailing line is re-read intact next poll.
func tailDests(ctx context.Context, path string, out func(Dest)) {
	seen := make(map[string]bool)
	var offset int64

	read := func() {
		f, err := os.Open(path)
		if err != nil {
			return // log not created yet; retry next tick
		}
		defer f.Close()
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return
		}
		r := bufio.NewReader(f)
		for {
			line, err := r.ReadBytes('\n')
			if err != nil {
				break // EOF or partial line: stop, leave offset before it
			}
			offset += int64(len(line))
			d, ok := parseDest(line)
			if !ok {
				continue
			}
			if key := d.Key(); !seen[key] {
				seen[key] = true
				out(d)
			}
		}
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		read()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// printSummary writes the exit summary: what was saved, or that nothing was.
func printSummary(w io.Writer, saved []SavedProfile) {
	if len(saved) == 0 {
		fmt.Fprintln(w, "netjail watch: no profile saved.")
		return
	}
	for _, s := range saved {
		fmt.Fprintf(w, "netjail watch: saved profile %q with %d entr%s: %v\n",
			s.Name, len(s.Hosts), plural(len(s.Hosts)), s.Hosts)
	}
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
