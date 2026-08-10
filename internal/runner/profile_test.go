package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/profile"
)

// isolateProfiles points XDG_CONFIG_HOME at a per-test temp dir so profile reads/writes
// never touch the operator's real home.
func isolateProfiles(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
}

// runProfile drives ProfileCmd and returns its exit code plus captured stdout/stderr.
func runProfile(args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = ProfileCmd(args, &o, &e)
	return code, o.String(), e.String()
}

func TestProfileCmdLifecycle(t *testing.T) {
	isolateProfiles(t)

	// create with allow entries and a logging toggle.
	if code, _, errOut := runProfile("create", "work", "--allow", "api.anthropic.com", "--allow", "*.github.com", "--log-dns"); code != 0 {
		t.Fatalf("create: code=%d stderr=%q", code, errOut)
	}

	// list shows the created profile, one per line.
	code, out, errOut := runProfile("list")
	if code != 0 {
		t.Fatalf("list: code=%d stderr=%q", code, errOut)
	}
	if strings.TrimSpace(out) != "work" {
		t.Fatalf("list out = %q, want %q", out, "work")
	}

	// show prints the resolved entries (with kind) and the logging flags.
	code, out, errOut = runProfile("show", "work")
	if code != 0 {
		t.Fatalf("show: code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"api.anthropic.com", "*.github.com", "wildcard", "dns=true", "connections=false"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show out %q missing %q", out, want)
		}
	}

	// validate succeeds on a well-formed profile.
	if code, _, errOut := runProfile("validate", "work"); code != 0 {
		t.Fatalf("validate: code=%d stderr=%q", code, errOut)
	}

	// delete removes it, and a subsequent list is empty.
	if code, _, errOut := runProfile("delete", "work"); code != 0 {
		t.Fatalf("delete: code=%d stderr=%q", code, errOut)
	}
	code, out, errOut = runProfile("list")
	if code != 0 {
		t.Fatalf("list after delete: code=%d stderr=%q", code, errOut)
	}
	if strings.TrimSpace(out) != "" {
		t.Fatalf("list after delete = %q, want empty", out)
	}
}

func TestProfileCmdShowEmptyAllow(t *testing.T) {
	isolateProfiles(t)
	if err := profile.CreateFromAllow("blockall", nil, api.Logging{DNS: true, Connections: true}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	code, out, errOut := runProfile("show", "blockall")
	if code != 0 {
		t.Fatalf("show: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "(none)") {
		t.Fatalf("show out %q should mark an empty allow-set", out)
	}
	if !strings.Contains(out, "dns=true") || !strings.Contains(out, "connections=true") {
		t.Fatalf("show out %q missing logging flags", out)
	}
}

func TestProfileCmdUsageAndRuntimeErrors(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string // substring expected on stderr
	}{
		{"no subcommand", nil, 2, "usage: netjail profile"},
		{"unknown subcommand", []string{"bogus"}, 2, "unknown profile command"},
		{"create missing name", []string{"create"}, 2, "requires a <name>"},
		{"create stray positional", []string{"create", "work", "extra"}, 2, "unexpected argument"},
		{"create invalid entry", []string{"create", "bad", "--allow", "not a domain!!"}, 1, "not a domain!!"},
		{"create bad name", []string{"create", "a/b", "--allow", "api.anthropic.com"}, 1, "invalid profile name"},
		{"show missing name", []string{"show"}, 2, "requires a <name>"},
		{"show extra name", []string{"show", "a", "b"}, 2, "single <name>"},
		{"show not found", []string{"show", "ghost"}, 1, "not found"},
		{"delete not found", []string{"delete", "ghost"}, 1, "not found"},
		{"validate not found", []string{"validate", "ghost"}, 1, "not found"},
		{"validate missing name", []string{"validate"}, 2, "requires a <name>"},
		{"list extra arg", []string{"list", "junk"}, 2, "takes no arguments"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			isolateProfiles(t)
			code, out, errOut := runProfile(c.args...)
			if code != c.wantCode {
				t.Fatalf("code=%d (stdout=%q stderr=%q), want %d", code, out, errOut, c.wantCode)
			}
			if !strings.Contains(errOut, c.wantErr) {
				t.Fatalf("stderr %q does not contain %q", errOut, c.wantErr)
			}
		})
	}
}

func TestProfileCmdValidateSurfacesBadEntry(t *testing.T) {
	isolateProfiles(t)
	// Hand-write a profile whose entry only fails at validation time.
	dir := profile.Dir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	badYAML := "allow:\n  - \"a.*.com\"\nlogging:\n  dns: false\n  connections: false\n"
	if err := os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte(badYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runProfile("validate", "broken")
	if code != 1 {
		t.Fatalf("validate: code=%d, want 1", code)
	}
	if !strings.Contains(errOut, "a.*.com") {
		t.Fatalf("stderr %q should name the offending entry", errOut)
	}
}

func TestParseRunFlagsProfile(t *testing.T) {
	flags, target, err := ParseRunFlags([]string{"--profile", "work", "--allow", "x.example.com", "--", "curl"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if flags.Profile != "work" {
		t.Fatalf("Profile = %q, want %q", flags.Profile, "work")
	}
	if len(flags.Allow) != 1 || flags.Allow[0] != "x.example.com" {
		t.Fatalf("Allow = %v, want [x.example.com]", flags.Allow)
	}
	if len(target) != 1 || target[0] != "curl" {
		t.Fatalf("target = %v, want [curl]", target)
	}
}

func TestParseRunFlagsProfileDefaultsEmpty(t *testing.T) {
	flags, _, err := ParseRunFlags([]string{"--allow", "x.example.com", "--", "curl"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if flags.Profile != "" {
		t.Fatalf("Profile = %q, want empty when --profile is absent", flags.Profile)
	}
}

func TestBuildPolicyMergesProfileFlagsAndFile(t *testing.T) {
	isolateProfiles(t)
	if err := profile.CreateFromAllow("work",
		[]string{"api.anthropic.com", "*.github.com"},
		api.Logging{DNS: true}); err != nil {
		t.Fatalf("seed profile: %v", err)
	}

	// Flags contribute a fresh entry plus a duplicate of a profile entry (must dedup).
	pol, err := BuildPolicy([]string{"1.2.3.4", "api.anthropic.com"}, "", "work")
	if err != nil {
		t.Fatalf("BuildPolicy: %v", err)
	}

	raws := map[string]int{}
	for _, e := range pol.Allow {
		raws[e.Raw]++
	}
	for _, want := range []string{"1.2.3.4", "api.anthropic.com", "*.github.com"} {
		if raws[want] != 1 {
			t.Fatalf("entry %q appears %d times, want exactly 1 (union+dedup); allow=%v", want, raws[want], pol.Allow)
		}
	}
	if len(pol.Allow) != 3 {
		t.Fatalf("len(Allow) = %d, want 3; allow=%v", len(pol.Allow), pol.Allow)
	}
	if !pol.Logging.DNS {
		t.Fatal("Logging.DNS should be OR'd in from the profile")
	}
}

func TestBuildPolicyMissingProfileIsError(t *testing.T) {
	isolateProfiles(t)
	if _, err := BuildPolicy(nil, "", "ghost"); err == nil {
		t.Fatal("expected an error for a named profile that does not exist")
	}
}

func TestBuildPolicyNoProfileUnchanged(t *testing.T) {
	pol, err := BuildPolicy([]string{"example.com"}, "", "")
	if err != nil {
		t.Fatalf("BuildPolicy: %v", err)
	}
	if len(pol.Allow) != 1 || pol.Allow[0].Raw != "example.com" {
		t.Fatalf("Allow = %v, want [example.com]", pol.Allow)
	}
}
