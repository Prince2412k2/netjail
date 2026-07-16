package daemon

import "fmt"

// deriveRunID builds a runID for a run from the peer's PID and a monotonically
// increasing per-daemon sequence number. It deliberately avoids wall-clock time or
// randomness: pid+seq is already unique for the lifetime of a running daemon (a pid
// cannot be sandboxed twice concurrently, and seq never repeats), and the result must
// match firewall's runIDPattern (letters, digits, '_', '-') plus cgroup's
// single-path-component requirement.
func deriveRunID(pid int, seq uint64) string {
	return fmt.Sprintf("p%d-%d", pid, seq)
}
