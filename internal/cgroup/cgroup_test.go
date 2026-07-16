package cgroup

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestParsePopulated(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    bool
		wantErr bool
	}{
		{name: "populated", content: "populated 1\nfrozen 0\n", want: true},
		{name: "empty", content: "populated 0\nfrozen 0\n", want: false},
		{name: "populated only", content: "populated 1\n", want: true},
		{name: "order swapped", content: "frozen 0\npopulated 0\n", want: false},
		{name: "missing key", content: "frozen 0\n", wantErr: true},
		{name: "malformed value", content: "populated maybe\n", wantErr: true},
		{name: "empty file", content: "", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePopulated([]byte(tc.content))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got populated=%v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("populated = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReadPopulated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cgroup.events")
	if err := os.WriteFile(path, []byte("populated 1\nfrozen 0\n"), 0o644); err != nil {
		t.Fatalf("writing fixture: %v", err)
	}

	populated, err := readPopulated(path)
	if err != nil {
		t.Fatalf("readPopulated: %v", err)
	}
	if !populated {
		t.Fatalf("expected populated=true")
	}
}

func TestGroupPaths(t *testing.T) {
	g := &Group{
		mountPath: "/sys/fs/cgroup",
		absPath:   "/sys/fs/cgroup/netjail/run-123",
		relPath:   "netjail/run-123",
	}

	if got, want := g.Path(), "/sys/fs/cgroup/netjail/run-123"; got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
	if got, want := g.RelPath(), "netjail/run-123"; got != want {
		t.Errorf("RelPath() = %q, want %q", got, want)
	}
}

func TestMountCreateRejectsBadRunID(t *testing.T) {
	m := &Mount{path: t.TempDir()}

	if _, err := m.Create(""); err == nil {
		t.Fatalf("expected error for empty runID")
	}
	if _, err := m.Create("a/b"); err == nil {
		t.Fatalf("expected error for multi-component runID")
	}
}

// requireRootCgroup2 skips the test unless running as root on a machine
// with a real cgroup v2 mount at DefaultMount, matching the plan's
// root-gated integration test guidance.
func requireRootCgroup2(t *testing.T) *Mount {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("skipping root-gated cgroup integration test: not running as root")
	}
	m, err := DetectMount("")
	if err != nil {
		t.Skipf("skipping root-gated cgroup integration test: %v", err)
	}
	return m
}

func TestIntegrationLifecycle(t *testing.T) {
	m := requireRootCgroup2(t)

	runID := "test-run-cgroup-pkg"
	g, err := m.Create(runID)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Best-effort cleanup even on failure.
	defer g.Remove()

	if g.Path() != filepath.Join(m.Path(), "netjail", runID) {
		t.Fatalf("unexpected Path(): %s", g.Path())
	}
	if g.RelPath() != filepath.Join("netjail", runID) {
		t.Fatalf("unexpected RelPath(): %s", g.RelPath())
	}

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting sleep child: %v", err)
	}
	child := cmd.Process

	if err := g.AddPID(child.Pid); err != nil {
		child.Kill()
		cmd.Wait()
		t.Fatalf("AddPID: %v", err)
	}

	populated, err := readPopulated(g.eventsPath())
	if err != nil {
		t.Fatalf("readPopulated: %v", err)
	}
	if !populated {
		t.Fatalf("expected cgroup to be populated after AddPID")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := g.WaitEmpty(ctx)

	if err := child.Kill(); err != nil {
		t.Fatalf("killing child: %v", err)
	}
	cmd.Wait()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("WaitEmpty did not fire within 2s of child exit")
	}

	if err := g.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := g.Remove(); err != nil {
		t.Fatalf("Remove should be idempotent, got: %v", err)
	}
}
