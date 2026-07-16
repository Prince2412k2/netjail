package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/api"
)

func TestParseClassification(t *testing.T) {
	cases := []struct {
		name    string
		entry   string
		wantErr bool
		kind    api.EntryKind
	}{
		{"valid ipv4", "160.79.104.10", false, api.EntryIP},
		{"valid ipv4 zero", "0.0.0.0", false, api.EntryIP},
		{"invalid ip octet", "999.1.1.1", true, 0},
		{"invalid ip text", "not-an-ip-but-no-dots", true, 0}, // classified as domain, fails domain validation
		{"valid cidr", "10.0.0.0/8", false, api.EntryCIDR},
		{"valid cidr host bits", "10.0.0.5/24", false, api.EntryCIDR},
		{"invalid cidr prefix", "10.0.0.0/99", true, 0},
		{"invalid cidr garbage", "abc/8", true, 0},
		{"valid domain", "api.anthropic.com", false, api.EntryDomain},
		{"invalid domain single label", "localhost", true, 0},
		{"invalid domain bad char", "exa mple.com", true, 0},
		{"invalid domain leading hyphen", "-foo.com", true, 0},
		{"invalid domain mid wildcard", "a.*.com", true, 0},
		{"valid wildcard", "*.githubusercontent.com", false, api.EntryWildcard},
		{"invalid bare wildcard", "*", true, 0},
		{"invalid wildcard no domain", "*.", true, 0},
		{"invalid wildcard double star", "*.*.com", true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]string{tc.entry})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Parse(%q): expected error, got none", tc.entry)
				}
				if !strings.Contains(err.Error(), tc.entry) {
					t.Errorf("Parse(%q): error %q does not name the offending entry", tc.entry, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%q): unexpected error: %v", tc.entry, err)
			}
			if len(p.Allow) != 1 || p.Allow[0].Kind != tc.kind {
				t.Fatalf("Parse(%q): got %+v, want kind %v", tc.entry, p.Allow, tc.kind)
			}
			if p.Allow[0].Raw != tc.entry {
				t.Errorf("Parse(%q): Raw = %q, want %q", tc.entry, p.Allow[0].Raw, tc.entry)
			}
		})
	}
}

func TestParseMultipleEntries(t *testing.T) {
	p, err := Parse([]string{"example.com", "10.0.0.0/8", "1.2.3.4", "*.example.org"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(p.Allow) != 4 {
		t.Fatalf("got %d entries, want 4", len(p.Allow))
	}
}

func TestParseStopsAtFirstBadEntry(t *testing.T) {
	_, err := Parse([]string{"example.com", "not valid domain!!"})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "not valid domain!!") {
		t.Errorf("error %q does not name the bad entry", err.Error())
	}
}

func TestValidate(t *testing.T) {
	valid := api.Policy{Allow: []api.AllowEntry{
		{Raw: "example.com", Kind: api.EntryDomain},
		{Raw: "*.example.com", Kind: api.EntryWildcard},
		{Raw: "10.0.0.0/8", Kind: api.EntryCIDR},
		{Raw: "1.2.3.4", Kind: api.EntryIP},
	}}
	if err := Validate(valid); err != nil {
		t.Errorf("Validate(valid): unexpected error: %v", err)
	}

	cases := []struct {
		name  string
		entry api.AllowEntry
	}{
		{"bad ip", api.AllowEntry{Raw: "999.0.0.1", Kind: api.EntryIP}},
		{"bad cidr", api.AllowEntry{Raw: "10.0.0.0/99", Kind: api.EntryCIDR}},
		{"bad domain", api.AllowEntry{Raw: "not a domain", Kind: api.EntryDomain}},
		{"apex-only wildcard", api.AllowEntry{Raw: "*", Kind: api.EntryWildcard}},
		{"mid-string wildcard tagged as wildcard", api.AllowEntry{Raw: "a.*.com", Kind: api.EntryWildcard}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(api.Policy{Allow: []api.AllowEntry{tc.entry}})
			if err == nil {
				t.Fatalf("Validate(%+v): expected error, got none", tc.entry)
			}
			if !strings.Contains(err.Error(), tc.entry.Raw) {
				t.Errorf("Validate error %q does not name entry %q", err.Error(), tc.entry.Raw)
			}
		})
	}
}

func TestMerge(t *testing.T) {
	a := api.Policy{
		Allow:   []api.AllowEntry{{Raw: "example.com", Kind: api.EntryDomain}},
		Logging: api.Logging{DNS: true, Connections: false},
	}
	b := api.Policy{
		Allow: []api.AllowEntry{
			{Raw: "example.com", Kind: api.EntryDomain},
			{Raw: "*.example.org", Kind: api.EntryWildcard},
		},
		Logging: api.Logging{DNS: false, Connections: true},
	}
	merged := Merge(a, b)
	if len(merged.Allow) != 2 {
		t.Fatalf("got %d entries after merge, want 2 (dedup): %+v", len(merged.Allow), merged.Allow)
	}
	if !merged.Logging.DNS || !merged.Logging.Connections {
		t.Errorf("Merge logging = %+v, want both true", merged.Logging)
	}
}

func TestMergeEmpty(t *testing.T) {
	merged := Merge()
	if len(merged.Allow) != 0 {
		t.Errorf("Merge() with no args should produce empty policy, got %+v", merged)
	}
}

func TestMatcherExactAndWildcard(t *testing.T) {
	p := api.Policy{Allow: []api.AllowEntry{
		{Raw: "example.com", Kind: api.EntryDomain},
		{Raw: "*.x.com", Kind: api.EntryWildcard},
		{Raw: "1.2.3.4", Kind: api.EntryIP},
		{Raw: "10.0.0.0/8", Kind: api.EntryCIDR},
	}}
	m := NewMatcher(p)

	cases := []struct {
		name string
		want bool
	}{
		{"example.com", true},
		{"other.com", false},
		{"a.x.com", true},
		{"a.b.x.com", true},
		{"x.com", false}, // apex excluded
		{"xx.com", false},
		{"ax.com", false},
		{"1.2.3.4", false}, // IP entries aren't names
	}
	for _, tc := range cases {
		if got := m.Matches(tc.name); got != tc.want {
			t.Errorf("Matches(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMatcherCaseInsensitive(t *testing.T) {
	p := api.Policy{Allow: []api.AllowEntry{{Raw: "Example.com", Kind: api.EntryDomain}}}
	m := NewMatcher(p)
	if !m.Matches("example.COM") {
		t.Error("Matches should be case-insensitive")
	}
}

func TestLoadFileValid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	content := `
allow:
  - example.com
  - "*.example.org"
  - 10.0.0.0/8
  - 1.2.3.4
logging:
  dns: true
  connections: false
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: unexpected error: %v", err)
	}
	if len(p.Allow) != 4 {
		t.Fatalf("got %d entries, want 4", len(p.Allow))
	}
	if !p.Logging.DNS || p.Logging.Connections {
		t.Errorf("Logging = %+v, want {DNS:true Connections:false}", p.Logging)
	}
}

func TestLoadFileMalformedYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("allow: [this is not\n  valid: yaml: at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

func TestLoadFileBadEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	content := "allow:\n  - not a valid domain!!\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadFile(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "not a valid domain!!") {
		t.Errorf("error %q does not name the bad entry", err.Error())
	}
}

func TestLoadFileMissing(t *testing.T) {
	_, err := LoadFile("/nonexistent/path/policy.yaml")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestMatcherTrailingDotFQDN(t *testing.T) {
	p, err := Parse([]string{"api.anthropic.com", "*.github.com"})
	if err != nil {
		t.Fatal(err)
	}
	m := NewMatcher(p)
	cases := map[string]bool{
		"api.anthropic.com.":  true,  // exact + trailing dot
		"api.anthropic.com":   true,  // exact
		"a.github.com.":       true,  // wildcard + trailing dot
		"github.com.":         false, // apex excluded even with dot
		"evil.com.":           false,
	}
	for name, want := range cases {
		if got := m.Matches(name); got != want {
			t.Errorf("Matches(%q) = %v, want %v", name, got, want)
		}
	}
}
