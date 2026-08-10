// Package netns joins the calling process to a network namespace and reports
// which namespace a process is currently in.
//
// Entering is a one-way, irreversible step for the caller: setns(2) with
// CLONE_NEWNET requires CAP_SYS_ADMIN in the namespace's owning user namespace,
// which an unprivileged process in the initial user namespace does not have. That
// asymmetry is what makes the sandbox hold — a process placed inside cannot
// return to the host namespace, and neither can any of its children, because
// namespace membership is inherited across both fork and exec.
package netns

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// Enter joins the current thread to the network namespace bound at path.
//
// Network namespace membership is a property of a *thread*, not a process, and the
// Go runtime is multithreaded. The caller must therefore have locked itself to its
// OS thread and must exec immediately afterwards: execve destroys every thread but
// the calling one, at which point the surviving thread's namespaces become the new
// program's. Enter locks the thread itself and deliberately never unlocks it, so a
// caller that forgets cannot end up with a process whose threads disagree about
// which namespace they are in.
func Enter(path string) error {
	runtime.LockOSThread()

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("netns: opening %s: %w", path, err)
	}
	defer f.Close()

	if _, _, errno := syscall.Syscall(sysSetns, f.Fd(), syscall.CLONE_NEWNET, 0); errno != 0 {
		return fmt.Errorf("netns: setns(%s): %w", path, errno)
	}
	return nil
}

// Inode returns the namespace inode number for a namespace handle such as
// /run/netns/netjail or /proc/self/ns/net. Two paths naming the same namespace
// share an inode, which is the only reliable way to prove a process really is
// inside the namespace we think it is.
func Inode(path string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("netns: stat %s: %w", path, err)
	}
	return uint64(st.Ino), nil
}

// SelfInode returns the calling process's current network namespace inode.
func SelfInode() (uint64, error) {
	return Inode("/proc/self/ns/net")
}

// Exists reports whether a namespace handle is present and is a namespace we can
// stat. It does not prove the namespace is correctly configured; that is
// internal/check's job.
func Exists(path string) bool {
	_, err := Inode(path)
	return err == nil
}

// InNamespace reports whether the calling process is already inside the namespace
// bound at path. Used to keep `netjail shell` from nesting itself and to let `netjail status`
// describe where it is running.
func InNamespace(path string) bool {
	want, err := Inode(path)
	if err != nil {
		return false
	}
	got, err := SelfInode()
	if err != nil {
		return false
	}
	return want == got
}
