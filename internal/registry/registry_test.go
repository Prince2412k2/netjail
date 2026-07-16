package registry

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gateway/netjail/internal/api"
)

func newTestRegistry(t *testing.T) (*Registry, string) {
	t.Helper()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	r, err := New(statePath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r, statePath
}

func TestNewMissingFile(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "does-not-exist.json")
	r, err := New(statePath)
	if err != nil {
		t.Fatalf("New with missing file: %v", err)
	}
	if got := r.List(); len(got) != 0 {
		t.Fatalf("expected empty registry, got %v", got)
	}
}

func TestAddRemoveList(t *testing.T) {
	r, _ := newTestRegistry(t)

	p1 := api.TrackedProc{PID: 111, Binary: "curl", PolicySource: "flags", RunID: "run-1", StartedAtUnix: 1}
	p2 := api.TrackedProc{PID: 222, Binary: "wget", PolicySource: "flags", RunID: "run-2", StartedAtUnix: 2}

	if err := r.Add(p1); err != nil {
		t.Fatalf("Add p1: %v", err)
	}
	if err := r.Add(p2); err != nil {
		t.Fatalf("Add p2: %v", err)
	}

	got := r.List()
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d: %v", len(got), got)
	}

	if err := r.Remove("run-1"); err != nil {
		t.Fatalf("Remove run-1: %v", err)
	}
	got = r.List()
	if len(got) != 1 || got[0].RunID != "run-2" {
		t.Fatalf("expected only run-2 left, got %v", got)
	}
}

func TestSnapshotPersistsAndReloads(t *testing.T) {
	r, statePath := newTestRegistry(t)

	entries := []api.TrackedProc{
		{PID: 111, Binary: "curl", PolicySource: "flags", RunID: "run-1", StartedAtUnix: 1},
		{PID: 222, Binary: "wget", PolicySource: "profile:default", RunID: "run-2", StartedAtUnix: 2},
		{PID: 333, Binary: "some-cli", PolicySource: "/etc/netjail/policy.yaml", RunID: "run-3", StartedAtUnix: 3},
	}
	for _, e := range entries {
		if err := r.Add(e); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}

	r2, err := New(statePath)
	if err != nil {
		t.Fatalf("New (reload): %v", err)
	}
	got := r2.List()
	if len(got) != len(entries) {
		t.Fatalf("reloaded registry has %d entries, want %d", len(got), len(entries))
	}

	byRunID := make(map[string]api.TrackedProc, len(got))
	for _, p := range got {
		byRunID[p.RunID] = p
	}
	for _, want := range entries {
		got, ok := byRunID[want.RunID]
		if !ok {
			t.Fatalf("missing run %s after reload", want.RunID)
		}
		if got != want {
			t.Fatalf("run %s: got %+v, want %+v", want.RunID, got, want)
		}
	}
}

func TestConcurrentAddRemoveList(t *testing.T) {
	r, _ := newTestRegistry(t)

	const goroutines = 20
	const iterations = 25

	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				runID := fmt.Sprintf("run-%d-%d", g, i)
				p := api.TrackedProc{
					PID:           1000 + g*iterations + i,
					Binary:        "prog",
					PolicySource:  "flags",
					RunID:         runID,
					StartedAtUnix: time.Now().Unix(),
				}
				if err := r.Add(p); err != nil {
					t.Errorf("Add: %v", err)
				}
				_ = r.List()
				if err := r.Remove(runID); err != nil {
					t.Errorf("Remove: %v", err)
				}
				_ = r.List()
			}
		}(g)
	}
	wg.Wait()

	if got := r.List(); len(got) != 0 {
		t.Fatalf("expected empty registry after concurrent add/remove, got %d entries", len(got))
	}
}

func TestSnapshotAlwaysValidJSONUnderConcurrentMutation(t *testing.T) {
	r, statePath := newTestRegistry(t)

	const goroutines = 8
	const iterations = 50

	var writers sync.WaitGroup
	stop := make(chan struct{})
	readerDone := make(chan struct{})

	// Reader goroutine: repeatedly reads the snapshot file directly and asserts it
	// parses as valid JSON, racing against the writers below.
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			data, err := os.ReadFile(statePath)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				t.Errorf("reading snapshot: %v", err)
				return
			}
			if len(data) == 0 {
				continue
			}
			var procs []api.TrackedProc
			if err := json.Unmarshal(data, &procs); err != nil {
				t.Errorf("snapshot is not valid JSON: %v", err)
				return
			}
		}
	}()

	for g := 0; g < goroutines; g++ {
		writers.Add(1)
		go func(g int) {
			defer writers.Done()
			for i := 0; i < iterations; i++ {
				runID := fmt.Sprintf("run-%d-%d", g, i)
				p := api.TrackedProc{PID: 2000 + g, Binary: "prog", PolicySource: "flags", RunID: runID, StartedAtUnix: 1}
				_ = r.Add(p)
				_ = r.Remove(runID)
			}
		}(g)
	}

	writers.Wait()
	close(stop)
	<-readerDone
}

func TestReconcileDropsDeadPIDs(t *testing.T) {
	r, _ := newTestRegistry(t)

	deadPID := deadPID(t)
	livePID := os.Getpid()

	dead := api.TrackedProc{PID: deadPID, Binary: "gone", PolicySource: "flags", RunID: "dead-run", StartedAtUnix: 1}
	live := api.TrackedProc{PID: livePID, Binary: "self", PolicySource: "flags", RunID: "live-run", StartedAtUnix: 2}

	if err := r.Add(dead); err != nil {
		t.Fatalf("Add dead: %v", err)
	}
	if err := r.Add(live); err != nil {
		t.Fatalf("Add live: %v", err)
	}

	droppedRunIDs := r.Reconcile()
	if len(droppedRunIDs) != 1 || droppedRunIDs[0] != "dead-run" {
		t.Fatalf("expected [dead-run] dropped, got %v", droppedRunIDs)
	}

	got := r.List()
	if len(got) != 1 || got[0].RunID != "live-run" {
		t.Fatalf("expected only live-run to remain, got %v", got)
	}
}

// deadPID spawns a trivial child process, waits for it to exit and reap it, and
// returns its now-unused PID. This gives a PID that is guaranteed not to be alive
// (unlike a hardcoded high number, which could theoretically be reused).
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("running /bin/true: %v", err)
	}
	return cmd.Process.Pid
}
