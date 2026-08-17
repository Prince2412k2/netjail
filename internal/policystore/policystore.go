// Package policystore holds the live policy and reloads it when the file changes.
//
// Two properties matter more than anything else here:
//
//   - A reader never observes a partially applied policy. Readers take an
//     immutable snapshot with one atomic load and hold it for the whole request,
//     so a request's host check and its path check always agree.
//   - A failed reload never widens access. The new policy is fully compiled and
//     validated before it is installed; on any error the previous one stays in
//     place, and if there was no previous one the store remains empty, which the
//     policy package treats as deny-all.
//
// Nothing here touches the firewall. A policy reload is a pointer swap in user
// space, so there is no instant during a reload at which enforcement is relaxed.
package policystore

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/gateway/netjail/internal/cspolicy"
)

// Store is the live policy. The zero value is usable and denies everything.
type Store struct {
	cur atomic.Pointer[cspolicy.Policy]

	// Counters for netjail status. Reloads that fail are as interesting as ones that
	// succeed, because a stale-but-valid policy looks identical from outside.
	loads    atomic.Uint64
	failures atomic.Uint64
	lastErr  atomic.Pointer[string]
}

// Load returns the current policy, which may be nil. A nil policy denies
// everything; callers pass it straight to cspolicy, which handles that case.
func (s *Store) Load() *cspolicy.Policy { return s.cur.Load() }

// Reload reads, validates and installs the policy at path.
//
// On any error the current policy is left exactly as it was. That is the whole
// point: a syntax error introduced by a half-saved edit must not open the sandbox
// up, and must not close a working one either.
func (s *Store) Reload(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		s.recordFailure(err)
		return fmt.Errorf("policystore: reading %s: %w", path, err)
	}

	p, err := cspolicy.Compile(raw)
	if err != nil {
		s.recordFailure(err)
		return err
	}

	// The swap. A single atomic store, so there is no window in which a reader
	// could see anything other than the old policy or the new one.
	s.cur.Store(p)
	s.loads.Add(1)
	s.lastErr.Store(nil)
	return nil
}

func (s *Store) recordFailure(err error) {
	s.failures.Add(1)
	msg := err.Error()
	s.lastErr.Store(&msg)
}

// Stats reports reload history for netjail status.
func (s *Store) Stats() (loads, failures uint64, lastErr string) {
	if e := s.lastErr.Load(); e != nil {
		lastErr = *e
	}
	return s.loads.Load(), s.failures.Load(), lastErr
}

// debounce is how long to wait after a filesystem event before reloading.
// Editors do not write a file once: vim writes a temporary file and renames it,
// and several editors emit a truncate followed by a write. Reloading on the first
// event would read a half-written file and log a spurious validation failure.
const debounce = 150 * time.Millisecond

// Watcher reloads a Store when its policy file changes.
type Watcher struct {
	store *Store
	path  string

	// OnReload and OnError are called after each attempt. They must not block.
	OnReload func(p *cspolicy.Policy)
	OnError  func(err error)
}

// NewWatcher returns a Watcher for the policy at path.
func NewWatcher(s *Store, path string) *Watcher {
	return &Watcher{store: s, path: path}
}

// Run performs an initial load and then watches for changes until ctx-like
// cancellation via the stop channel.
//
// The initial load is allowed to fail. Starting anyway, with an empty store that
// denies everything, is the correct behaviour: refusing to start would leave the
// namespace with no listener, which is a different and more confusing failure than
// a proxy that is up and refusing every request for a stated reason.
func (w *Watcher) Run(stop <-chan struct{}) error {
	if err := w.store.Reload(w.path); err != nil {
		w.notifyError(fmt.Errorf("initial policy load failed, denying all traffic until it is fixed: %w", err))
	} else {
		w.notifyReload()
	}

	// Watch the containing directory rather than the file. An atomic save replaces
	// the inode, so a watch on the file itself would follow the old, deleted one
	// and never fire again.
	dir := filepath.Dir(w.path)
	events, closeWatch, err := watchDir(dir)
	if err != nil {
		return fmt.Errorf("policystore: watching %s: %w", dir, err)
	}
	defer closeWatch()

	base := filepath.Base(w.path)
	var timer *time.Timer
	var timerC <-chan time.Time

	for {
		select {
		case <-stop:
			return nil

		case name, ok := <-events:
			if !ok {
				return nil
			}
			if name != base {
				continue
			}
			if timer != nil {
				timer.Stop()
			}
			timer = time.NewTimer(debounce)
			timerC = timer.C

		case <-timerC:
			timerC = nil
			w.reloadNow()
		}
	}
}

// ReloadNow performs an immediate reload, for SIGHUP.
func (w *Watcher) ReloadNow() { w.reloadNow() }

func (w *Watcher) reloadNow() {
	if err := w.store.Reload(w.path); err != nil {
		// Keep the previous policy and say so loudly. Silence here would leave the
		// operator believing an edit took effect when it did not.
		w.notifyError(err)
		return
	}
	w.notifyReload()
}

func (w *Watcher) notifyReload() {
	if w.OnReload != nil {
		w.OnReload(w.store.Load())
	}
}

func (w *Watcher) notifyError(err error) {
	if w.OnError != nil {
		w.OnError(err)
	}
}
