package daemon

import (
	"regexp"
	"testing"
)

// runIDPattern mirrors firewall's runIDPattern (unexported there) to confirm
// deriveRunID's output stays within the charset firewall/cgroup require.
var runIDCharsetPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func TestDeriveRunID(t *testing.T) {
	if got := deriveRunID(1234, 1); got != "p1234-1" {
		t.Errorf("deriveRunID(1234, 1) = %q, want p1234-1", got)
	}
	if got := deriveRunID(1234, 2); got == deriveRunID(1234, 1) {
		t.Errorf("deriveRunID must differ across sequence numbers for the same pid, got %q both times", got)
	}
	if got := deriveRunID(1, 1); got == deriveRunID(2, 1) {
		t.Errorf("deriveRunID must differ across pids for the same sequence number, got %q both times", got)
	}
	if !runIDCharsetPattern.MatchString(deriveRunID(999, 42)) {
		t.Errorf("deriveRunID output must match the firewall/cgroup-safe charset")
	}
}
