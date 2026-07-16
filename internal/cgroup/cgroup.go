// Package cgroup manages the cgroup v2 lifecycle for a single netjail run:
// creating a per-run cgroup, moving a PID into it, watching for it to empty,
// and removing it. Creating and joining cgroups requires root; path
// construction and the cgroup.events parser are plain functions usable
// without root or a live cgroup filesystem.
package cgroup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultMount is the conventional location of the cgroup v2 unified
// hierarchy on modern Linux systems.
const DefaultMount = "/sys/fs/cgroup"

// rootDir is the name of the parent cgroup under the mount that holds every
// netjail run's cgroup.
const rootDir = "netjail"

// pollInterval is how often WaitEmpty falls back to re-reading cgroup.events
// if inotify setup fails.
const pollInterval = 200 * time.Millisecond

// ErrNotCgroupV2 is returned when the detected mount is not a cgroup v2
// (unified) hierarchy — typically because the host is still on cgroup v1.
var ErrNotCgroupV2 = errors.New("cgroup: host is not using the cgroup v2 unified hierarchy")

// Mount represents a verified cgroup v2 unified mount point.
type Mount struct {
	path string
}

// DetectMount verifies that path is a mounted cgroup v2 filesystem and
// returns a Mount handle for it. Pass "" to use DefaultMount.
func DetectMount(path string) (*Mount, error) {
	if path == "" {
		path = DefaultMount
	}

	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return nil, fmt.Errorf("cgroup: statfs %s: %w", path, err)
	}

	// CGROUP2_SUPER_MAGIC, see linux/magic.h.
	const cgroup2SuperMagic = 0x63677270
	if int64(st.Type) != cgroup2SuperMagic {
		return nil, fmt.Errorf("%w (expected cgroup2 filesystem at %s; if this host boots with cgroup v1, add systemd.unified_cgroup_hierarchy=1 to the kernel command line or upgrade to a distro that defaults to cgroup v2)", ErrNotCgroupV2, path)
	}

	return &Mount{path: path}, nil
}

// Path returns the absolute path of the mount point.
func (m *Mount) Path() string {
	return m.path
}

// Create makes the per-run cgroup /<mount>/netjail/<runID>, creating the
// shared netjail parent cgroup first if it does not already exist. runID
// must be a non-empty string safe to use as a single path component (no
// slashes).
func (m *Mount) Create(runID string) (*Group, error) {
	if runID == "" {
		return nil, errors.New("cgroup: runID must not be empty")
	}
	if filepath.Base(runID) != runID {
		return nil, fmt.Errorf("cgroup: runID %q must be a single path component", runID)
	}

	parent := filepath.Join(m.path, rootDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("cgroup: creating parent cgroup %s (are you root?): %w", parent, err)
	}

	abs := filepath.Join(parent, runID)
	if err := os.Mkdir(abs, 0o755); err != nil {
		return nil, fmt.Errorf("cgroup: creating run cgroup %s: %w", abs, err)
	}

	rel, err := filepath.Rel(m.path, abs)
	if err != nil {
		// Cannot happen: abs was built from m.path via filepath.Join above.
		return nil, fmt.Errorf("cgroup: computing relative path for %s: %w", abs, err)
	}

	return &Group{mountPath: m.path, absPath: abs, relPath: rel}, nil
}

// Open returns a handle to an already-existing run cgroup without creating it, for
// teardown or re-adoption after a daemon restart (Create would fail with EEXIST).
func (m *Mount) Open(runID string) (*Group, error) {
	if runID == "" || filepath.Base(runID) != runID {
		return nil, fmt.Errorf("cgroup: invalid runID %q", runID)
	}
	abs := filepath.Join(m.path, rootDir, runID)
	rel, err := filepath.Rel(m.path, abs)
	if err != nil {
		return nil, fmt.Errorf("cgroup: computing relative path for %s: %w", abs, err)
	}
	return &Group{mountPath: m.path, absPath: abs, relPath: rel}, nil
}

// Create verifies the default cgroup v2 mount and creates the per-run
// cgroup in one step. Equivalent to DetectMount("") followed by Create.
func Create(runID string) (*Group, error) {
	m, err := DetectMount("")
	if err != nil {
		return nil, err
	}
	return m.Create(runID)
}

// Group is a single run's cgroup: /<mount>/netjail/<runID>.
type Group struct {
	mountPath string
	absPath   string
	relPath   string
}

// Path returns the absolute filesystem path of the cgroup.
func (g *Group) Path() string {
	return g.absPath
}

// RelPath returns the cgroup's path relative to the cgroup v2 mount root,
// e.g. "netjail/<runID>". This is the form the firewall's `socket cgroupv2`
// match expects.
func (g *Group) RelPath() string {
	return g.relPath
}

// AddPID moves the process with the given pid into this cgroup by writing
// it to the cgroup's cgroup.procs file.
func (g *Group) AddPID(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("cgroup: invalid pid %d", pid)
	}
	procsPath := filepath.Join(g.absPath, "cgroup.procs")
	if err := os.WriteFile(procsPath, []byte(fmt.Sprintf("%d", pid)), 0o644); err != nil {
		return fmt.Errorf("cgroup: adding pid %d to %s: %w", pid, procsPath, err)
	}
	return nil
}

// Remove deletes the cgroup directory. This only succeeds once the cgroup
// is empty (no member processes and no child cgroups). Removing an
// already-absent cgroup is not an error, so Remove is safe to call more
// than once.
func (g *Group) Remove() error {
	err := os.Remove(g.absPath)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	return fmt.Errorf("cgroup: removing %s: %w", g.absPath, err)
}

// eventsPath returns the path to this group's cgroup.events file.
func (g *Group) eventsPath() string {
	return filepath.Join(g.absPath, "cgroup.events")
}

// WaitEmpty returns a channel that receives a single value once the
// cgroup's cgroup.events file reports "populated 0" (no processes remain)
// or ctx is cancelled, whichever comes first. It watches for changes via
// inotify, falling back to polling if the inotify watch cannot be
// established. The returned channel is closed after the single send.
func (g *Group) WaitEmpty(ctx context.Context) <-chan struct{} {
	out := make(chan struct{}, 1)

	go func() {
		defer close(out)

		signal := func() {
			select {
			case out <- struct{}{}:
			default:
			}
		}

		// Check the current state first in case it's already empty.
		if populated, err := readPopulated(g.eventsPath()); err == nil && !populated {
			signal()
			return
		}

		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		if err != nil {
			g.waitEmptyPoll(ctx, signal)
			return
		}
		defer unix.Close(fd)

		wd, err := unix.InotifyAddWatch(fd, g.eventsPath(), unix.IN_MODIFY)
		if err != nil {
			unix.Close(fd)
			g.waitEmptyPoll(ctx, signal)
			return
		}
		defer unix.InotifyRmWatch(fd, uint32(wd))

		file := os.NewFile(uintptr(fd), "inotify")
		defer file.Close()

		buf := make([]byte, 4096)
		for {
			if populated, err := readPopulated(g.eventsPath()); err == nil && !populated {
				signal()
				return
			}

			deadline := time.Now().Add(pollInterval)
			file.SetReadDeadline(deadline)

			select {
			case <-ctx.Done():
				signal()
				return
			default:
			}

			_, err := file.Read(buf)
			if err != nil {
				// Timeout or transient error: loop back and re-check the
				// file, honoring ctx cancellation each pass.
				continue
			}
		}
	}()

	return out
}

// waitEmptyPoll is the fallback path used when inotify is unavailable; it
// polls cgroup.events on a fixed interval.
func (g *Group) waitEmptyPoll(ctx context.Context, signal func()) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		if populated, err := readPopulated(g.eventsPath()); err == nil && !populated {
			signal()
			return
		}

		select {
		case <-ctx.Done():
			signal()
			return
		case <-ticker.C:
		}
	}
}
