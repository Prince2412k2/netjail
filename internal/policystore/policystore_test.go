package policystore

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const good = `{"whitelist":["api.anthropic.com:443"]}`
const good2 = `{"whitelist":["api.anthropic.com:443","registry.npmjs.org:443"]}`
const bad = `{"whitelist":[`

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Atomic saves replace the inode, which is how vim and most editors write. The
// watcher must follow the path, not the file it originally opened.
func writeAtomic(t *testing.T, path, body string) {
	t.Helper()
	tmp := path + ".tmp"
	write(t, tmp, body)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// The zero value denies everything. This is the state before the first load, and
// it must not be mistaken for "no restrictions".
func TestZeroStoreDeniesEverything(t *testing.T) {
	var s Store
	if p := s.Load(); p != nil {
		t.Fatal("a fresh store must hold no policy")
	}
	if d := s.Load().CheckHost("api.anthropic.com:443"); d.Allow {
		t.Fatal("a fresh store must deny")
	}
}

func TestReloadInstallsPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	write(t, path, good)

	var s Store
	if err := s.Reload(path); err != nil {
		t.Fatal(err)
	}
	if d := s.Load().CheckHost("api.anthropic.com:443"); !d.Allow {
		t.Fatal("the loaded policy should allow its whitelisted host")
	}
}

// The central fail-closed property: a broken edit must leave the working policy
// exactly as it was, neither widening nor narrowing it.
func TestFailedReloadKeepsPreviousPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	write(t, path, good)

	var s Store
	if err := s.Reload(path); err != nil {
		t.Fatal(err)
	}
	before := s.Load()

	write(t, path, bad)
	if err := s.Reload(path); err == nil {
		t.Fatal("expected the invalid policy to be rejected")
	}

	if s.Load() != before {
		t.Fatal("a failed reload must not replace the policy")
	}
	if d := s.Load().CheckHost("api.anthropic.com:443"); !d.Allow {
		t.Error("the previous policy must keep working after a failed reload")
	}
	if d := s.Load().CheckHost("evil.com:443"); d.Allow {
		t.Error("a failed reload must not widen access")
	}
}

// With nothing good to fall back to, a failed load must leave the store empty,
// which denies everything.
func TestFailedFirstLoadDeniesAll(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	write(t, path, bad)

	var s Store
	if err := s.Reload(path); err == nil {
		t.Fatal("expected an error")
	}
	if s.Load() != nil {
		t.Fatal("a failed first load must leave the store empty")
	}
	if d := s.Load().CheckHost("api.anthropic.com:443"); d.Allow {
		t.Fatal("an empty store must deny everything")
	}
}

func TestMissingFileDeniesAll(t *testing.T) {
	var s Store
	if err := s.Reload(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("a missing policy file must be an error")
	}
	if s.Load() != nil {
		t.Fatal("a missing policy file must leave the store empty, i.e. deny-all")
	}
}

func TestStatsTrackFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	write(t, path, good)

	var s Store
	_ = s.Reload(path)
	write(t, path, bad)
	_ = s.Reload(path)

	loads, failures, lastErr := s.Stats()
	if loads != 1 || failures != 1 {
		t.Errorf("Stats() = (%d loads, %d failures), want (1, 1)", loads, failures)
	}
	if lastErr == "" {
		t.Error("a failed reload should record why")
	}

	// A subsequent success must clear the error, or cs status would show a stale
	// complaint about a problem the operator already fixed.
	write(t, path, good2)
	_ = s.Reload(path)
	if _, _, lastErr := s.Stats(); lastErr != "" {
		t.Errorf("a successful reload should clear the last error, got %q", lastErr)
	}
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// The end-to-end hot-reload behaviour: an edit takes effect without restarting
// anything.
func TestWatcherAppliesEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	write(t, path, good)

	var s Store
	w := NewWatcher(&s, path)
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- w.Run(stop) }()
	defer func() { close(stop); <-done }()

	if !waitFor(t, 2*time.Second, func() bool { return s.Load() != nil }) {
		t.Fatal("the initial load never happened")
	}
	if d := s.Load().CheckHost("registry.npmjs.org:443"); d.Allow {
		t.Fatal("npmjs should not be allowed yet")
	}

	writeAtomic(t, path, good2)

	if !waitFor(t, 3*time.Second, func() bool {
		return s.Load().CheckHost("registry.npmjs.org:443").Allow
	}) {
		t.Fatal("the edit never took effect")
	}
}

// A broken save must not disturb the running policy, and must be reported.
func TestWatcherKeepsGoodPolicyOnBadEdit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	write(t, path, good)

	var s Store
	w := NewWatcher(&s, path)

	errs := make(chan error, 8)
	w.OnError = func(err error) { errs <- err }

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- w.Run(stop) }()
	defer func() { close(stop); <-done }()

	if !waitFor(t, 2*time.Second, func() bool { return s.Load() != nil }) {
		t.Fatal("the initial load never happened")
	}
	before := s.Load()

	writeAtomic(t, path, bad)

	select {
	case <-errs:
	case <-time.After(3 * time.Second):
		t.Fatal("a broken policy must produce a visible error")
	}

	if s.Load() != before {
		t.Fatal("a broken save must not replace the running policy")
	}
	if d := s.Load().CheckHost("api.anthropic.com:443"); !d.Allow {
		t.Error("the previous policy must keep working")
	}
}

// A watch on the file itself would follow the deleted inode after an atomic save
// and never fire again. Watching the directory is what makes repeated edits work.
func TestWatcherSurvivesRepeatedAtomicSaves(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	write(t, path, good)

	var s Store
	w := NewWatcher(&s, path)
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- w.Run(stop) }()
	defer func() { close(stop); <-done }()

	if !waitFor(t, 2*time.Second, func() bool { return s.Load() != nil }) {
		t.Fatal("the initial load never happened")
	}

	for i := 0; i < 3; i++ {
		writeAtomic(t, path, good2)
		if !waitFor(t, 3*time.Second, func() bool {
			return s.Load().CheckHost("registry.npmjs.org:443").Allow
		}) {
			t.Fatalf("edit %d never took effect", i)
		}
		writeAtomic(t, path, good)
		if !waitFor(t, 3*time.Second, func() bool {
			return !s.Load().CheckHost("registry.npmjs.org:443").Allow
		}) {
			t.Fatalf("revert %d never took effect", i)
		}
	}
}
