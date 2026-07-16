package firewall

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/api"
)

func TestRenderOnly_Enforce(t *testing.T) {
	out, err := RenderOnly("run123", "netjail/run123", "127.0.0.1:5353", api.ModeEnforce)
	if err != nil {
		t.Fatalf("RenderOnly: %v", err)
	}

	wantTable := "table inet netjail_run123 {"
	if !strings.Contains(out, wantTable) {
		t.Errorf("missing table decl %q in:\n%s", wantTable, out)
	}
	if !strings.Contains(out, `socket cgroupv2 level 2 "netjail/run123"`) {
		t.Errorf("missing cgroup match with level 2 in:\n%s", out)
	}
	if !strings.Contains(out, "type nat hook output priority -100") {
		t.Errorf("missing nat output chain in:\n%s", out)
	}
	if !strings.Contains(out, "udp dport 53 redirect to :5353") || !strings.Contains(out, "tcp dport 53 redirect to :5353") {
		t.Errorf("missing DNS redirect rules in:\n%s", out)
	}
	if !strings.Contains(out, "type filter hook output priority 0") {
		t.Errorf("missing filter output chain in:\n%s", out)
	}
	if !strings.Contains(out, "ip daddr @allow4 log prefix \"netjail_run123 allow \" group 0 counter accept") {
		t.Errorf("missing logged allow-set accept rule in:\n%s", out)
	}
	if !strings.Contains(out, "meta nfproto ipv6 drop") {
		t.Errorf("missing IPv6 drop in:\n%s", out)
	}
	if !strings.Contains(out, "log prefix \"netjail_run123 block \" group 0 counter drop") {
		t.Errorf("missing logged default drop in:\n%s", out)
	}
	// Regression (fail-open bug): the default-deny drop must NOT be limited to tcp/udp,
	// or ICMP and other protocols escape enforcement.
	if strings.Contains(out, "meta l4proto { tcp, udp }") {
		t.Errorf("default drop must match all protocols, not just tcp/udp:\n%s", out)
	}
	if !strings.Contains(out, "set allow4 {") {
		t.Errorf("missing allow4 set decl in:\n%s", out)
	}
}

func TestRenderOnly_Observe(t *testing.T) {
	out, err := RenderOnly("run456", "netjail/run456", "127.0.0.1:5353", api.ModeObserve)
	if err != nil {
		t.Fatalf("RenderOnly: %v", err)
	}
	if strings.Contains(out, "ip daddr @allow4 accept") {
		t.Errorf("observe mode must never accept via allow4, got:\n%s", out)
	}
	if !strings.Contains(out, "set allow4 {") {
		t.Errorf("observe mode must still declare the (empty) allow4 set in:\n%s", out)
	}
	if !strings.Contains(out, "counter drop") {
		t.Errorf("observe mode must still default-drop in:\n%s", out)
	}
	if !strings.Contains(out, "meta nfproto ipv6 drop") {
		t.Errorf("observe mode must still drop IPv6 in:\n%s", out)
	}
}

func TestRenderOnly_LevelDerivedFromPath(t *testing.T) {
	cases := []struct {
		path      string
		wantLevel int
	}{
		{"netjail_smoke", 1},
		{"netjail/abc123", 2},
		{"/netjail/abc123/", 2},
	}
	for _, c := range cases {
		out, err := RenderOnly("r1", c.path, "127.0.0.1:53", api.ModeEnforce)
		if err != nil {
			t.Fatalf("RenderOnly(%q): %v", c.path, err)
		}
		want := "level " + itoa(c.wantLevel)
		if !strings.Contains(out, want) {
			t.Errorf("path %q: expected %q in output:\n%s", c.path, want, out)
		}
	}
}

func TestRenderOnly_RejectsBadInput(t *testing.T) {
	if _, err := RenderOnly("bad id", "netjail/x", "127.0.0.1:53", api.ModeEnforce); err == nil {
		t.Error("expected error for runID with a space")
	}
	if _, err := RenderOnly("run1", "", "127.0.0.1:53", api.ModeEnforce); err == nil {
		t.Error("expected error for empty cgroupRelPath")
	}
	if _, err := RenderOnly("run1", `netjail/"x`, "127.0.0.1:53", api.ModeEnforce); err == nil {
		t.Error("expected error for cgroupRelPath containing a quote")
	}
	if _, err := RenderOnly("run1", "netjail/x", "not-a-hostport", api.ModeEnforce); err == nil {
		t.Error("expected error for dnsProxyAddr without a port")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

// requireRoot skips the test unless running as root with a working nft binary,
// matching the project convention that privileged integration tests degrade to
// a skip everywhere else so `go test ./...` stays green off the target VM.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("skipping root-gated firewall integration test: not running as root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("skipping root-gated firewall integration test: nft binary not found")
	}
}

func TestSetupAddTeardown_Integration(t *testing.T) {
	requireRoot(t)

	// nft's `socket cgroupv2` resolves the path to a cgroup id at rule-load time, so the
	// cgroup must exist before Setup (mirrors the daemon's cgroup.Create -> firewall.Setup
	// ordering). Create a real cgroup under the v2 root for the test and clean it up.
	cgPath := "netjail_itest1"
	cgAbs := "/sys/fs/cgroup/" + cgPath
	if err := os.Mkdir(cgAbs, 0o755); err != nil && !os.IsExist(err) {
		t.Fatalf("creating test cgroup %s: %v", cgAbs, err)
	}
	defer os.Remove(cgAbs)

	runID := "itest1"
	h, err := Setup(runID, cgPath, "127.0.0.1:15353", api.ModeEnforce)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}

	if err := h.Add(runID, "93.184.216.34", 60); err != nil {
		t.Fatalf("Add: %v", err)
	}

	listOut, err := exec.Command("nft", "list", "ruleset").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list ruleset: %v: %s", err, listOut)
	}
	list := string(listOut)
	if !strings.Contains(list, "netjail_"+runID) {
		t.Fatalf("expected table netjail_%s in ruleset:\n%s", runID, list)
	}
	if !strings.Contains(list, "93.184.216.34") {
		t.Fatalf("expected allow-set element in ruleset:\n%s", list)
	}

	if err := h.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	listOut, err = exec.Command("nft", "list", "ruleset").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list ruleset (after teardown): %v: %s", err, listOut)
	}
	if strings.Contains(string(listOut), "netjail_"+runID) {
		t.Fatalf("table netjail_%s still present after Teardown:\n%s", runID, listOut)
	}

	// Idempotent: tearing down again must not error.
	if err := h.Teardown(); err != nil {
		t.Fatalf("second Teardown must be a no-op, got: %v", err)
	}
}
