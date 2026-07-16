package daemon

import "testing"

// TestUnwinder_LIFOOrder proves setup's failure path tears down resources in reverse
// creation order (last created, first removed) — the ordering that matters for a
// safe unwind (e.g. don't try to remove a cgroup before removing its firewall rules).
func TestUnwinder_LIFOOrder(t *testing.T) {
	var order []string
	var u unwinder
	u.add(func() { order = append(order, "registry") })
	u.add(func() { order = append(order, "cgroup") })
	u.add(func() { order = append(order, "firewall") })
	u.add(func() { order = append(order, "logfile") })
	u.add(func() { order = append(order, "dnsproxy") })

	u.unwind()

	want := []string{"dnsproxy", "logfile", "firewall", "cgroup", "registry"}
	if len(order) != len(want) {
		t.Fatalf("unwind ran %d steps, want %d", len(order), len(want))
	}
	for i := range want {
		if order[i] != want[i] {
			t.Errorf("step %d = %q, want %q (full order: %v)", i, order[i], want[i], order)
		}
	}
}

// TestUnwinder_EmptyIsNoop proves unwinding with no steps recorded (failure before
// anything was created) does not panic.
func TestUnwinder_EmptyIsNoop(t *testing.T) {
	var u unwinder
	u.unwind() // must not panic
}

// TestUnwinder_PartialFailure proves that only steps added before a failure run —
// mirroring setup() bailing out partway through and unwinding just what exists so far.
func TestUnwinder_PartialFailure(t *testing.T) {
	var order []string
	var u unwinder
	u.add(func() { order = append(order, "registry") })
	u.add(func() { order = append(order, "cgroup") })
	// Simulate failure right after cgroup creation, before firewall/dns/log steps
	// were ever added.
	u.unwind()

	want := []string{"cgroup", "registry"}
	if len(order) != len(want) || order[0] != want[0] || order[1] != want[1] {
		t.Errorf("got %v, want %v", order, want)
	}
}
