// Package registry tracks the processes netjaild has placed under enforcement so
// `netjail ps` can list them and the daemon can recover after a crash. It keeps an
// in-memory map guarded by a mutex and mirrors every mutation to a JSON snapshot on
// disk, written atomically, so state survives a daemon restart.
package registry

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/gateway/netjail/internal/api"
)

// Registry is the daemon's in-memory table of tracked runs, backed by a JSON snapshot
// at statePath. All methods are safe for concurrent use.
type Registry struct {
	mu        sync.Mutex
	statePath string
	procs     map[string]api.TrackedProc // keyed by RunID
}

// New loads a prior snapshot from statePath if one exists. A missing file is not an
// error: the registry simply starts empty.
func New(statePath string) (*Registry, error) {
	r := &Registry{
		statePath: statePath,
		procs:     make(map[string]api.TrackedProc),
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, fmt.Errorf("registry: reading snapshot %s: %w", statePath, err)
	}
	if len(data) == 0 {
		return r, nil
	}

	var procs []api.TrackedProc
	if err := json.Unmarshal(data, &procs); err != nil {
		return nil, fmt.Errorf("registry: parsing snapshot %s: %w", statePath, err)
	}
	for _, p := range procs {
		r.procs[p.RunID] = p
	}
	return r, nil
}

// Add records a tracked process and persists the updated snapshot.
func (r *Registry) Add(p api.TrackedProc) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.procs[p.RunID] = p
	return r.persistLocked()
}

// Remove drops the entry for runID, if present, and persists the updated snapshot.
func (r *Registry) Remove(runID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	delete(r.procs, runID)
	return r.persistLocked()
}

// List returns a snapshot of all currently tracked processes.
func (r *Registry) List() []api.TrackedProc {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]api.TrackedProc, 0, len(r.procs))
	for _, p := range r.procs {
		out = append(out, p)
	}
	return out
}

// Reconcile drops any entry whose PID no longer exists on the host — e.g. the daemon
// crashed and restarted while a tracked process had already exited. It returns the
// RunIDs of the dropped entries so the caller can also tear down their leftover
// cgroup/firewall state.
func (r *Registry) Reconcile() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	var dropped []string
	for runID, p := range r.procs {
		if !pidAlive(p.PID) {
			dropped = append(dropped, runID)
			delete(r.procs, runID)
		}
	}
	if len(dropped) > 0 {
		// Best-effort persist: Reconcile has no error return in the contract, and a
		// failed write here just means the next mutation retries it.
		_ = r.persistLocked()
	}
	return dropped
}

// pidAlive reports whether pid refers to a currently running process. It sends the
// null signal (0), which performs existence/permission checks without actually
// signaling the process.
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = proc.Signal(syscall.Signal(0))
	if err == nil {
		return true
	}
	// EPERM means the process exists but we can't signal it — still alive.
	return err == syscall.EPERM
}

// persistLocked writes the current registry contents to statePath. Callers must hold
// r.mu. The write is atomic: it writes to a temp file in the same directory, then
// renames it over statePath, so a reader never observes a partial snapshot.
func (r *Registry) persistLocked() error {
	procs := make([]api.TrackedProc, 0, len(r.procs))
	for _, p := range r.procs {
		procs = append(procs, p)
	}

	data, err := json.MarshalIndent(procs, "", "  ")
	if err != nil {
		return fmt.Errorf("registry: marshaling snapshot: %w", err)
	}

	dir := filepath.Dir(r.statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("registry: creating state dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".registry-*.tmp")
	if err != nil {
		return fmt.Errorf("registry: creating temp snapshot in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("registry: writing temp snapshot %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("registry: syncing temp snapshot %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("registry: closing temp snapshot %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, r.statePath); err != nil {
		return fmt.Errorf("registry: renaming snapshot into place %s: %w", r.statePath, err)
	}
	return nil
}
