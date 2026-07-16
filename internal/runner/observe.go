package runner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/logevent"
)

// ObserveCmd implements `netjail observe`. Unlike RunCmd it fork+waits instead of
// exec'ing: the CLI process survives the target so it can read the run's log and print
// a summary of attempted destinations afterward (FR-010, SC-011) — impossible once
// exec has replaced the process image.
func ObserveCmd(args []string, stdout, stderr io.Writer) int {
	flags, target, err := ParseObserveFlags(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	// Observe always runs with an empty allow-set (FR-010); the policy sent is empty,
	// the daemon enforces that by mode rather than by an allowlist.
	client, resp, ok := preflightAndSetup(stderr, api.Policy{}, target[0], api.ModeObserve, flags.Log)
	if !ok {
		return 1
	}
	client.Close()

	// The daemon reports the JSONL log it writes for this run. Prefer that; fall back to
	// an explicit --log, then to the DefaultLogPath convention only if the daemon told us
	// nothing (older daemon).
	logPath := resp.LogPath
	if logPath == "" {
		logPath = flags.Log
	}
	if logPath == "" {
		logPath = logevent.DefaultLogPath(os.Getpid())
	}

	cmd := exec.Command(target[0], target[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = os.Environ()

	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 1
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				cmd.Process.Signal(sig)
			case <-done:
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	close(done)
	signal.Stop(sigCh)

	dests, derr := DistinctDestinations(logPath)
	if derr != nil {
		fmt.Fprintln(stderr, "netjail: reading observe log:", derr)
	} else {
		for _, d := range dests {
			fmt.Fprintln(stdout, d)
		}
	}

	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		fmt.Fprintln(stderr, "netjail:", waitErr)
		return 1
	}
	return 0
}

// logRecord decodes just the fields DistinctDestinations needs from a JSONL connection
// line (see internal/logevent's jsonlConn wire shape). DNS lines don't have "port" or
// "action" and are skipped by the Action check below.
type logRecord struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Action string `json:"action"`
}

// DistinctDestinations reads a run's JSONL log and returns the distinct attempted
// destinations ("host:port"), in first-seen order, for `netjail observe`'s summary.
func DistinctDestinations(logPath string) ([]string, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", logPath, err)
	}
	defer f.Close()

	seen := make(map[string]bool)
	var dests []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec logRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			continue
		}
		if rec.Action == "" {
			continue // a DNS record, not a connection attempt
		}
		host := rec.Domain
		if host == "" {
			host = rec.IP
		}
		dest := fmt.Sprintf("%s:%d", host, rec.Port)
		if seen[dest] {
			continue
		}
		seen[dest] = true
		dests = append(dests, dest)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scanning %s: %w", logPath, err)
	}
	return dests, nil
}
