//go:build linux && arm64

package netns

// sysSetns is the setns(2) syscall number on arm64. See setns_amd64.go for why
// this is spelled out rather than imported.
const sysSetns = uintptr(268)
