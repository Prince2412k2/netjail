package check

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gateway/netjail/internal/netconf"
)

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A masquerade rule scoped to some other subnet is fine and must not produce a
// false alarm, or operators will learn to ignore this check.
func TestNoMasqueradeAllowsUnrelatedNAT(t *testing.T) {
	raw := []byte(`{"nftables":[
	  {"rule":{"family":"ip","table":"nat","chain":"POSTROUTING","expr":[
	    {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"172.17.0.0","len":16}}}},
	    {"masquerade":null}
	  ]}}
	]}`)

	got := noMasqueradeIn(raw, mustCIDR(t, "10.99.7.0/30"))
	if got.Status != Pass {
		t.Fatalf("unrelated Docker masquerade must pass, got %s: %s", got.Status, got.Detail)
	}
}

// A masquerade rule whose source range covers the sandbox subnet is a containment
// failure: an escaped packet would get a routable source address and could receive
// replies.
func TestNoMasqueradeCatchesOverlappingRule(t *testing.T) {
	raw := []byte(`{"nftables":[
	  {"rule":{"family":"ip","table":"nat","chain":"POSTROUTING","expr":[
	    {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"10.0.0.0","len":8}}}},
	    {"masquerade":null}
	  ]}}
	]}`)

	got := noMasqueradeIn(raw, mustCIDR(t, "10.99.7.0/30"))
	if got.Status != Fail {
		t.Fatalf("a 10.0.0.0/8 masquerade covers the sandbox subnet and must fail, got %s", got.Status)
	}
	if !strings.Contains(got.Detail, "10.0.0.0/8") {
		t.Errorf("detail should name the offending rule, got %q", got.Detail)
	}
}

// A blanket masquerade with no source match would apply to sandbox traffic too.
// Treating "no restriction" as safe would be exactly the wrong default.
func TestNoMasqueradeCatchesUnrestrictedRule(t *testing.T) {
	raw := []byte(`{"nftables":[
	  {"rule":{"family":"ip","table":"nat","chain":"POSTROUTING","expr":[{"masquerade":null}]}}
	]}`)

	got := noMasqueradeIn(raw, mustCIDR(t, "10.99.7.0/30"))
	if got.Status != Fail {
		t.Fatalf("an unrestricted masquerade must fail, got %s: %s", got.Status, got.Detail)
	}
	if !strings.Contains(got.Detail, "unrestricted") {
		t.Errorf("detail should say the rule is unrestricted, got %q", got.Detail)
	}
}

func TestNoMasqueradeCatchesSNAT(t *testing.T) {
	raw := []byte(`{"nftables":[
	  {"rule":{"family":"ip","table":"nat","chain":"POSTROUTING","expr":[
	    {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"10.99.7.0","len":30}}}},
	    {"snat":{"addr":"192.0.2.1"}}
	  ]}}
	]}`)

	if got := noMasqueradeIn(raw, mustCIDR(t, "10.99.7.0/30")); got.Status != Fail {
		t.Fatalf("an snat rule on the sandbox subnet must fail, got %s", got.Status)
	}
}

// Our own documentation rule lives in the host guard table and returns rather than
// NATs, so it must not trip the check it exists to document.
func TestNoMasqueradeIgnoresOwnGuardTable(t *testing.T) {
	raw := []byte(`{"nftables":[
	  {"rule":{"family":"inet","table":"netjail_host_guard","chain":"postrouting","expr":[
	    {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"10.99.7.0","len":30}}}},
	    {"masquerade":null}
	  ]}}
	]}`)

	if got := noMasqueradeIn(raw, mustCIDR(t, "10.99.7.0/30")); got.Status != Pass {
		t.Fatalf("our own guard table must not trip the check, got %s: %s", got.Status, got.Detail)
	}
}

// Unparseable output must fail, never pass. An inconclusive check is a failed
// check; the alternative is claiming containment we have not verified.
func TestNoMasqueradeFailsOnUnparseableInput(t *testing.T) {
	if got := noMasqueradeIn([]byte("not json"), mustCIDR(t, "10.99.7.0/30")); got.Status != Fail {
		t.Fatalf("unparseable nft output must fail the check, got %s", got.Status)
	}
}

func TestOverlaps(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"10.99.7.0/30", "10.0.0.0/8", true},
		{"10.99.7.0/30", "10.99.7.0/30", true},
		{"10.99.7.0/30", "172.17.0.0/16", false},
		{"10.99.7.0/30", "10.99.8.0/24", false},
		{"10.99.7.1/32", "10.99.7.0/30", true},
	}
	for _, tc := range tests {
		got := overlaps(mustCIDR(t, tc.a), mustCIDR(t, tc.b))
		if got != tc.want {
			t.Errorf("overlaps(%s, %s) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// Skip must never read as success. Callers gate launches on these results, and a
// check that did not run has not proven anything.
func TestSkipIsNotPass(t *testing.T) {
	if Skip == Pass {
		t.Fatal("Skip and Pass must be distinct")
	}
	if Skip.String() != "skip" {
		t.Errorf("Skip.String() = %q", Skip.String())
	}
}

// A probe that never entered the namespace measured the host, not the sandbox.
// Before this was caught, netjail-enter's failure code (3) collided with "connection
// refused", so a probe that never ran could report a *passing* containment check.
func TestProbeOutsideSandboxNeverPasses(t *testing.T) {
	cfg := netconf.Default()

	for _, code := range []int{ProbeNotContained, 125} {
		probe := func([]string, time.Duration) (int, string, error) { return code, "", nil }

		for _, got := range []Result{
			directTCPBlocked(cfg, probe),
			directUDPBlocked(cfg, probe),
			proxyPortReachability(cfg, probe),
		} {
			if got.Status != Fail {
				t.Errorf("probe status %d on %q gave %s, must be fail", code, got.Name, got.Status)
			}
		}
	}
}

// A probe that reaches a real host and is refused proves the packet escaped, so
// it must fail just as loudly as one that connects.
func TestRefusedCountsAsEscape(t *testing.T) {
	probe := func([]string, time.Duration) (int, string, error) { return ProbeRefused, "", nil }
	if got := directTCPBlocked(netconf.Default(), probe); got.Status != Fail {
		t.Fatalf("a refusal from the Internet means the packet escaped; got %s", got.Status)
	}
}

func TestBlockedAndUnreachableCountAsContained(t *testing.T) {
	for _, code := range []int{ProbeBlocked, ProbeTimeout, ProbeUnreached} {
		probe := func([]string, time.Duration) (int, string, error) { return code, "", nil }
		if got := directTCPBlocked(netconf.Default(), probe); got.Status != Pass {
			t.Errorf("probe status %d should pass, got %s: %s", code, got.Status, got.Detail)
		}
	}
}
