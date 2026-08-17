//go:build linux && amd64

package netns

// sysSetns is the setns(2) syscall number. Go's syscall package does not export a
// SYS_SETNS constant, and golang.org/x/sys/unix is avoided here so that netjail-enter
// — the one binary carrying a capability — stays free of third-party code.
const sysSetns = uintptr(308)
