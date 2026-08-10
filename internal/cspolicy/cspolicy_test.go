package cspolicy

import (
	"strings"
	"testing"
)

func mustCompile(t *testing.T, src string) *Policy {
	t.Helper()
	p, err := Compile([]byte(src))
	if err != nil {
		t.Fatalf("Compile: %v\nsource: %s", err, src)
	}
	return p
}

const sample = `{
  "whitelist": [
    "api.anthropic.com:443",
    "downloads.example.com:443",
    "*.githubusercontent.com:443"
  ],
  "blocked_paths": [
    { "host": "api.anthropic.com", "path_prefix": "/api/event_logging" }
  ]
}`

// The examples from the brief, which are the acceptance criteria for the matcher.
func TestBriefExamples(t *testing.T) {
	p := mustCompile(t, sample)

	tests := []struct {
		host, path string
		want       Reason
	}{
		{"downloads.example.com", "/example-releases/2.1.226/linux-x64/some-cli", ReasonAllowed},
		{"api.anthropic.com", "/v1/messages", ReasonAllowed},
		{"api.anthropic.com", "/api/event_logging/v2/batch", ReasonBlockedPath},
	}
	for _, tc := range tests {
		if d := p.CheckHost(tc.host + ":443"); !d.Allow {
			t.Errorf("CheckHost(%s) = %s, want allowed", tc.host, d.Reason)
			continue
		}
		if d := p.CheckPath(tc.host, tc.path); d.Reason != tc.want {
			t.Errorf("CheckPath(%s, %s) = %s, want %s", tc.host, tc.path, d.Reason, tc.want)
		}
	}

	// Host not on the list is refused before any path is considered.
	if d := p.CheckHost("http-intake.logs.us5.datadoghq.com:443"); d.Allow {
		t.Error("an unlisted host must be blocked")
	} else if d.Reason != ReasonHostNotWhitelisted {
		t.Errorf("reason = %s, want host_not_whitelisted", d.Reason)
	}
}

// A nil policy is the state before the first successful load, and after a load
// that failed with nothing good to fall back to. It must deny everything.
func TestNilPolicyDeniesEverything(t *testing.T) {
	var p *Policy
	if d := p.CheckHost("api.anthropic.com:443"); d.Allow {
		t.Error("a nil policy must not allow anything")
	} else if d.Reason != ReasonPolicyUnavailable {
		t.Errorf("reason = %s, want policy_unavailable", d.Reason)
	}
	if d := p.CheckPath("api.anthropic.com", "/v1/messages"); d.Allow {
		t.Error("a nil policy must not allow any path")
	}
}

// An empty whitelist is a valid policy that permits nothing. It must not be
// confused with "no policy", and must certainly not permit everything.
func TestEmptyWhitelistAllowsNothing(t *testing.T) {
	p := mustCompile(t, `{"whitelist": []}`)
	if d := p.CheckHost("api.anthropic.com:443"); d.Allow {
		t.Error("an empty whitelist must allow nothing")
	}
}

func TestHostMatchingIsExact(t *testing.T) {
	p := mustCompile(t, `{"whitelist": ["github.com:443"]}`)

	allowed := []string{
		"github.com:443",
		"GitHub.com:443",  // case-insensitive
		"github.com.:443", // trailing root dot
	}
	for _, h := range allowed {
		if d := p.CheckHost(h); !d.Allow {
			t.Errorf("CheckHost(%q) = %s, want allowed", h, d.Reason)
		}
	}

	denied := []string{
		"api.github.com:443",          // a subdomain is not the apex
		"github.com:80",               // the port is part of the entry
		"github.com.attacker.tld:443", // suffix confusion
		"notgithub.com:443",           //
		"evilgithub.com:443",          //
		"github.com.evil.com:443",     //
	}
	for _, h := range denied {
		if d := p.CheckHost(h); d.Allow {
			t.Errorf("CheckHost(%q) was allowed; exact matching must reject it", h)
		}
	}
}

func TestWildcardSemantics(t *testing.T) {
	p := mustCompile(t, `{"whitelist": ["*.example.com:443"]}`)

	allowed := []string{"a.example.com:443", "a.b.example.com:443"}
	for _, h := range allowed {
		if d := p.CheckHost(h); !d.Allow {
			t.Errorf("CheckHost(%q) = %s, want allowed", h, d.Reason)
		}
	}

	denied := []string{
		"example.com:443",      // the apex is NOT covered; it must be listed separately
		"notexample.com:443",   //
		"evil-example.com:443", //
		"a.example.com:80",     // wrong port
		"aexample.com:443",     //
	}
	for _, h := range denied {
		if d := p.CheckHost(h); d.Allow {
			t.Errorf("CheckHost(%q) was allowed by *.example.com; it must not be", h)
		}
	}
}

func TestCompileRejectsBadEntries(t *testing.T) {
	tests := []struct {
		name, src, want string
	}{
		{"missing port", `{"whitelist":["example.com"]}`, "host:port"},
		{"bare wildcard", `{"whitelist":["*:443"]}`, "leading"},
		{"non-leading wildcard", `{"whitelist":["a.*.com:443"]}`, "leading"},
		{"unknown top-level key", `{"whitelst":["a.com:443"]}`, "unknown field"},
		{"path rule without leading slash", `{"whitelist":[],"blocked_paths":[{"host":"a.com","path_prefix":"api"}]}`, "must start with /"},
		{"path rule without host", `{"whitelist":[],"blocked_paths":[{"host":"","path_prefix":"/x"}]}`, "host is required"},
		{"no_intercept not whitelisted", `{"whitelist":[],"no_intercept":["a.com:443"]}`, "must also appear"},
		{"trailing garbage", `{"whitelist":[]} {"whitelist":[]}`, "trailing content"},
		{"not json", `{`, "parsing"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile([]byte(tc.src))
			if err == nil {
				t.Fatal("expected a compile error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// A path rule on a tunnelled host can never fire, because the connection is never
// decrypted. Accepting it would advertise protection that does not exist.
func TestPathRuleOnTunnelledHostIsRejected(t *testing.T) {
	_, err := Compile([]byte(`{
	  "whitelist": ["pinned.com:443"],
	  "no_intercept": ["pinned.com:443"],
	  "blocked_paths": [{"host":"pinned.com","path_prefix":"/x"}]
	}`))
	if err == nil || !strings.Contains(err.Error(), "no_intercept") {
		t.Fatalf("expected rejection, got %v", err)
	}
}

func TestNoInterceptTunnels(t *testing.T) {
	p := mustCompile(t, `{"whitelist":["pinned.com:443"],"no_intercept":["pinned.com:443"]}`)
	d := p.CheckHost("pinned.com:443")
	if !d.Allow || !d.Tunnel {
		t.Fatalf("expected an allowed tunnel, got allow=%v tunnel=%v", d.Allow, d.Tunnel)
	}
}

// Prefix evasion. A rule on /api/event_logging must not be defeated by traversal
// or percent-encoding.
func TestBlockedPathResistsEvasion(t *testing.T) {
	p := mustCompile(t, sample)

	blocked := []string{
		"/api/event_logging",
		"/api/event_logging/v2/batch",
		"/api/event_logging/v2/batch?token=secret",
		"/api/event_logging/../event_logging/v2",
		"/api/./event_logging/v2",
		"/api//event_logging/v2",
		"/api/event_logging/%2e%2e/event_logging/x",
		"http://api.anthropic.com/api/event_logging/v2", // absolute-form target
	}
	for _, target := range blocked {
		if d := p.CheckPath("api.anthropic.com", target); d.Reason != ReasonBlockedPath {
			t.Errorf("CheckPath(%q) = %s, want blocked_path", target, d.Reason)
		}
	}

	// path_prefix is a literal string prefix, not a path-segment prefix, so
	// /api/event_loggingX is blocked too. See the note on PathRule for why that
	// direction is the correct one to err in.
	if d := p.CheckPath("api.anthropic.com", "/api/event_loggingX"); d.Reason != ReasonBlockedPath {
		t.Errorf("path_prefix is a literal prefix; /api/event_loggingX should be blocked, got %s", d.Reason)
	}

	allowed := []string{
		"/v1/messages",
		"/api/event",
		"/other/api/event_logging",
	}
	for _, target := range allowed {
		if d := p.CheckPath("api.anthropic.com", target); d.Reason != ReasonAllowed {
			t.Errorf("CheckPath(%q) = %s, want allowed", target, d.Reason)
		}
	}
}

// A path rule applies only to the host it names.
func TestBlockedPathIsScopedToItsHost(t *testing.T) {
	p := mustCompile(t, sample)
	if d := p.CheckPath("downloads.example.com", "/api/event_logging/v2"); d.Reason != ReasonAllowed {
		t.Errorf("a rule for api.anthropic.com must not apply to downloads.example.com, got %s", d.Reason)
	}
}

func TestNormalizePath(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"/foo?a=secret&token=xyz", "/foo", true},
		{"/foo#frag", "/foo", true},
		{"/a/../b", "/b", true},
		{"/a/./b", "/a/b", true},
		{"//a//b", "/a/b", true},
		{"/", "/", true},
		{"http://host/a/b?x=1", "/a/b", true},
		{"https://host", "/", true},
		{"", "", false},
		{"foo", "", false}, // origin-form must be absolute
		{"*", "", false},   // OPTIONS * is not a path we can rule on
	}
	for _, tc := range tests {
		got, ok := NormalizePath(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("NormalizePath(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// The query string must be gone before anything downstream can see it. This is the
// first half of the privacy guarantee; internal/events enforces the other half.
func TestNormalizePathDropsQueryEntirely(t *testing.T) {
	const secret = "sk-ant-supersecret"
	got, ok := NormalizePath("/v1/messages?api_key=" + secret + "&x=1")
	if !ok {
		t.Fatal("expected a valid path")
	}
	if strings.Contains(got, secret) || strings.Contains(got, "?") || strings.Contains(got, "api_key") {
		t.Fatalf("normalized path still carries the query: %q", got)
	}
}

func TestCheckHostRejectsMalformedTarget(t *testing.T) {
	p := mustCompile(t, sample)
	for _, h := range []string{"no-port", "", ":::"} {
		if d := p.CheckHost(h); d.Allow {
			t.Errorf("CheckHost(%q) was allowed", h)
		}
	}
}

// Identical bytes must produce an identical version, and any change must produce a
// different one, so netjail status and the logs can identify a policy revision.
func TestVersionIsStableAndSensitive(t *testing.T) {
	a := mustCompile(t, sample)
	b := mustCompile(t, sample)
	if a.Version != b.Version {
		t.Error("the same source must produce the same version")
	}
	c := mustCompile(t, strings.Replace(sample, "/api/event_logging", "/api/metrics", 1))
	if a.Version == c.Version {
		t.Error("a changed source must produce a different version")
	}
}

func TestSummary(t *testing.T) {
	p := mustCompile(t, sample)
	hosts, paths, version := p.Summary()
	if hosts != 3 || paths != 1 || version == "" {
		t.Errorf("Summary() = (%d, %d, %q), want (3, 1, non-empty)", hosts, paths, version)
	}

	var nilp *Policy
	if h, pa, v := nilp.Summary(); h != 0 || pa != 0 || v != "" {
		t.Errorf("nil Summary() = (%d, %d, %q), want zeroes", h, pa, v)
	}
}
