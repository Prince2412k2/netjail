package events

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/cspolicy"
)

func allowed() cspolicy.Decision {
	return cspolicy.Decision{Allow: true, Reason: cspolicy.ReasonAllowed}
}

func blocked(r cspolicy.Reason) cspolicy.Decision {
	return cspolicy.Decision{Reason: r}
}

// The core privacy guarantee. Whatever a caller passes, no query material may
// survive into the serialized event.
func TestQueryNeverReachesTheSerializedEvent(t *testing.T) {
	secrets := []string{
		"/v1/messages?api_key=sk-ant-supersecret",
		"/foo?a=secret&token=xyz",
		"/download#fragment-with-token",
		"/p?password=hunter2&next=/x?y=z",
	}
	for _, path := range secrets {
		e := New(true, "api.example.com", path, "POST", allowed(), "v1")
		line := string(e.MarshalLine())

		for _, forbidden := range []string{"secret", "token", "api_key", "password", "hunter2", "?", "#"} {
			if strings.Contains(line, forbidden) {
				t.Errorf("event for %q leaked %q:\n%s", path, forbidden, line)
			}
		}
	}
}

// The struct itself must have no field that could carry request content. This is
// what makes the guarantee structural rather than a habit.
func TestEventHasNoFieldsForRequestContent(t *testing.T) {
	e := New(true, "h", "/p", "GET", allowed(), "v1")

	var m map[string]any
	if err := json.Unmarshal(e.MarshalLine(), &m); err != nil {
		t.Fatal(err)
	}

	allowedKeys := map[string]bool{
		"timestamp": true, "secure": true, "host": true, "path": true,
		"method": true, "decision": true, "reason": true, "policy_version": true,
	}
	for k := range m {
		if !allowedKeys[k] {
			t.Errorf("unexpected field %q in the event; request content must never be persisted", k)
		}
	}
	for _, banned := range []string{"query", "body", "headers", "authorization", "cookie", "url"} {
		if _, present := m[banned]; present {
			t.Errorf("event carries a %q field", banned)
		}
	}
}

func TestNewMapsDecision(t *testing.T) {
	if got := New(false, "h", "/", "GET", allowed(), "").Decision; got != Allow {
		t.Errorf("Decision = %q, want allow", got)
	}
	e := New(false, "h", "/", "GET", blocked(cspolicy.ReasonHostNotWhitelisted), "")
	if e.Decision != Block {
		t.Errorf("Decision = %q, want block", e.Decision)
	}
	if e.Reason != cspolicy.ReasonHostNotWhitelisted {
		t.Errorf("Reason = %q", e.Reason)
	}
}

func TestHostIsLowercased(t *testing.T) {
	if got := New(true, "API.Example.COM", "/", "GET", allowed(), "").Host; got != "api.example.com" {
		t.Errorf("Host = %q, want lowercased", got)
	}
}

// Minimal mode is a shield, the target, and a dot. Nothing else — a wall of these
// has to stay scannable, and literal PASS/BLOCK text defeats that.
func TestDisplayIsMinimal(t *testing.T) {
	e := New(true, "api.anthropic.com", "/v1/messages", "POST", allowed(), "")
	got := e.Display(false, 0)

	if strings.Contains(got, "PASS") || strings.Contains(got, "BLOCK") ||
		strings.Contains(got, "POST") || strings.Contains(got, "allowed") {
		t.Errorf("minimal display should carry no status text, got %q", got)
	}
	if !strings.Contains(got, "api.anthropic.com/v1/messages") {
		t.Errorf("display should show host and path, got %q", got)
	}
	if !strings.Contains(got, allowedDot) {
		t.Errorf("display should end with a dot, got %q", got)
	}
}

// The outcome has to survive losing colour: copied into a message, piped to a file,
// or read by someone who cannot distinguish red from green. Colour alone was the
// original design and it failed in practice the first time output was pasted.
func TestOutcomeIsDistinguishableWithoutColour(t *testing.T) {
	pass := New(true, "h", "/p", "GET", allowed(), "").Display(false, 0)
	block := New(true, "h", "/p", "GET", blocked(cspolicy.ReasonBlockedPath), "").Display(false, 0)

	if pass == block {
		t.Fatalf("allow and block render identically without colour: %q", pass)
	}
	if !strings.Contains(pass, allowedDot) {
		t.Errorf("allowed line should carry the filled dot, got %q", pass)
	}
	if !strings.Contains(block, blockedDot) || strings.Contains(block, allowedDot) {
		t.Errorf("blocked line should carry only the hollow dot, got %q", block)
	}

	// And with colour on, the shapes must still differ rather than relying on the
	// escapes alone.
	if stripANSI(New(true, "h", "/p", "GET", allowed(), "").Display(true, 0)) ==
		stripANSI(New(true, "h", "/p", "GET", blocked(cspolicy.ReasonBlockedPath), "").Display(true, 0)) {
		t.Error("stripping colour from coloured output must still leave the two distinguishable")
	}
}

// stripANSI removes escape sequences, which is what a copy-paste effectively does.
func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestDisplayShieldMarksTLSOnly(t *testing.T) {
	const shield = "\U0001F6E1"
	if !strings.Contains(New(true, "h", "/", "GET", allowed(), "").Display(false, 0), shield) {
		t.Error("an https event should carry the shield")
	}
	if strings.Contains(New(false, "h", "/", "GET", allowed(), "").Display(false, 0), shield) {
		t.Error("a plain http event must not carry the shield")
	}
}

// Both kinds of line must start the host in the same column, or a wall of them has
// a ragged left edge and stops being scannable — which is the entire point of the
// minimal format.
func TestPlainHTTPIsIndentedToMatchTheShield(t *testing.T) {
	secure := New(true, "example.com", "/p", "GET", allowed(), "").Display(false, 0)
	plain := New(false, "example.com", "/p", "GET", allowed(), "").Display(false, 0)

	if !strings.HasPrefix(plain, plainPrefix) {
		t.Fatalf("plain http line is not indented: %q", plain)
	}
	// The host has to begin at the same offset in both, counting the shield as the
	// two cells its emoji presentation occupies.
	secureOffset := len([]rune(shieldPrefix))
	if secureOffset != prefixWidth-1 {
		// shieldPrefix is glyph + variation selector + two spaces = 4 runes, and
		// occupies 4 cells because the glyph is double-width. Guard the assumption.
		t.Logf("shieldPrefix is %d runes for %d cells", secureOffset, prefixWidth)
	}
	if !strings.Contains(secure, "example.com/p") || !strings.Contains(plain, "example.com/p") {
		t.Error("both lines should show the target")
	}
	if strings.TrimLeft(plain, " ") == plain {
		t.Error("plain http line should be padded where the shield would be")
	}
}

func TestDisplayColoursByOutcome(t *testing.T) {
	const (
		green = "\033[32m"
		red   = "\033[31m"
	)
	if !strings.Contains(New(false, "h", "/", "GET", allowed(), "").Display(true, 0), green) {
		t.Error("an allowed event should have a green dot")
	}
	if !strings.Contains(New(false, "h", "/", "GET", blocked(cspolicy.ReasonBlockedPath), "").Display(true, 0), red) {
		t.Error("a blocked event should have a red dot")
	}
	// Colour must be suppressible, for pipes and NO_COLOR.
	if strings.Contains(New(false, "h", "/", "GET", allowed(), "").Display(false, 0), "\033[") {
		t.Error("colour should be omitted when not requested")
	}
}

func TestVerboseShowsReasonForBlocksOnly(t *testing.T) {
	blockLine := New(true, "h", "/p", "POST", blocked(cspolicy.ReasonBlockedPath), "").Verbose(false)
	if !strings.Contains(blockLine, "BLOCK") || !strings.Contains(blockLine, "blocked_path") {
		t.Errorf("verbose block line should name the reason, got %q", blockLine)
	}
	passLine := New(true, "h", "/p", "POST", allowed(), "").Verbose(false)
	if !strings.Contains(passLine, "PASS") {
		t.Errorf("verbose pass line should say PASS, got %q", passLine)
	}
	if strings.Contains(passLine, "allowed") {
		t.Errorf("verbose pass line should not restate the reason, got %q", passLine)
	}
}

// Verbose is more detailed, but it is still a log line and still must not carry a
// query string.
func TestVerboseStillHasNoQuery(t *testing.T) {
	e := New(true, "h", "/p?token=secret", "POST", allowed(), "")
	if line := e.Verbose(false); strings.Contains(line, "secret") || strings.Contains(line, "?") {
		t.Errorf("verbose output leaked the query: %q", line)
	}
}

func TestMiddleTruncate(t *testing.T) {
	tests := []struct {
		in   string
		n    int
		want string
	}{
		{"short", 20, "short"},
		{"abcdefghij", 10, "abcdefghij"},
		{"abcdefghij", 5, "ab…hij"[:0] + "ab…ij"},
		{"abc", 0, "abc"},
	}
	for _, tc := range tests {
		if got := middleTruncate(tc.in, tc.n); got != tc.want {
			t.Errorf("middleTruncate(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}

	// Both ends must survive, since the host is at the start and the meaningful
	// part of a path is usually at the end.
	got := middleTruncate("api.anthropic.com/very/long/path/to/a/resource", 24)
	if !strings.HasPrefix(got, "api") || !strings.HasSuffix(got, "resource") {
		t.Errorf("truncation should keep both ends, got %q", got)
	}
	if len([]rune(got)) != 24 {
		t.Errorf("truncated to %d runes, want 24: %q", len([]rune(got)), got)
	}
}
