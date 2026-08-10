package shellenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gateway/netjail/internal/netconf"
)

func envMap(kv []string) map[string]string {
	m := make(map[string]string, len(kv))
	for _, e := range kv {
		k, v, ok := strings.Cut(e, "=")
		if ok {
			m[k] = v
		}
	}
	return m
}

// The sandbox must not disturb the environment a process would otherwise have.
// Everything except the proxy and CA hints is inherited verbatim.
func TestEnvPreservesTheCallersEnvironment(t *testing.T) {
	base := []string{"HOME=/home/me", "PATH=/usr/bin", "TERM=xterm-256color", "MY_TOKEN=secret"}
	got := envMap(Env(base, netconf.Default(), "", ""))

	for k, want := range map[string]string{
		"HOME":     "/home/me",
		"PATH":     "/usr/bin",
		"TERM":     "xterm-256color",
		"MY_TOKEN": "secret",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
}

func TestEnvSetsProxyAndMarker(t *testing.T) {
	cfg := netconf.Default()
	got := envMap(Env(nil, cfg, "", ""))

	want := "http://" + cfg.HostAddr(cfg.HTTPPort)
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	if got[Marker] != "1" {
		t.Errorf("%s = %q, want 1", Marker, got[Marker])
	}
}

// An existing proxy setting in the caller's environment must be replaced, not
// duplicated: a stale value later in the slice would win in some readers.
func TestEnvReplacesRatherThanDuplicates(t *testing.T) {
	cfg := netconf.Default()
	base := []string{"HTTPS_PROXY=http://corporate:3128"}
	out := Env(base, cfg, "", "")

	var count int
	for _, e := range out {
		if strings.HasPrefix(e, "HTTPS_PROXY=") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("HTTPS_PROXY appears %d times, want exactly 1", count)
	}
	if envMap(out)["HTTPS_PROXY"] != "http://"+cfg.HostAddr(cfg.HTTPPort) {
		t.Error("the sandbox proxy must win over an inherited one")
	}
}

// Before the CA exists, pointing tools at a nonexistent bundle would break TLS
// verification outright. Absent is the correct value, not a made-up path.
func TestEnvOmitsCAVarsWhenThereIsNoCA(t *testing.T) {
	got := envMap(Env(nil, netconf.Default(), "", ""))
	for _, k := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "SSL_CERT_DIR"} {
		if _, present := got[k]; present {
			t.Errorf("%s must not be set when no CA exists", k)
		}
	}
}

func TestEnvSetsCAVarsWhenPresent(t *testing.T) {
	got := envMap(Env(nil, netconf.Default(), "/ca/bundle.crt", "/ca/ca.crt"))

	for _, k := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO"} {
		if got[k] != "/ca/bundle.crt" {
			t.Errorf("%s = %q, want the bundle", k, got[k])
		}
	}
	// Node appends rather than replaces, so it takes the bare CA.
	if got["NODE_EXTRA_CA_CERTS"] != "/ca/ca.crt" {
		t.Errorf("NODE_EXTRA_CA_CERTS = %q, want the bare CA", got["NODE_EXTRA_CA_CERTS"])
	}
	// Empty rather than absent, so OpenSSL cannot fall back to the system dir and
	// ignore SSL_CERT_FILE.
	if v, ok := got["SSL_CERT_DIR"]; !ok || v != "" {
		t.Errorf("SSL_CERT_DIR = %q (present=%v), want empty and present", v, ok)
	}
}

func TestDetectShell(t *testing.T) {
	for path, want := range map[string]ShellKind{
		"/bin/bash":     Bash,
		"/usr/bin/bash": Bash,
		"/usr/bin/zsh":  Zsh,
		"/usr/bin/fish": Other,
		"/bin/sh":       Other,
	} {
		if got := DetectShell(path); got != want {
			t.Errorf("DetectShell(%q) = %v, want %v", path, got, want)
		}
	}
}

// The user's own startup files must be sourced before the prompt is decorated, or
// their PS1 overwrites ours and the indicator silently disappears.
func TestRCFileSourcesUserFilesBeforeSettingPrompt(t *testing.T) {
	dir := t.TempDir()
	path, argv, _, err := RCFile(dir, Bash, Options{})
	if err != nil {
		t.Fatal(err)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)

	srcIdx := strings.Index(text, ".bashrc")
	psIdx := strings.Index(text, "PS1=")
	if srcIdx < 0 || psIdx < 0 {
		t.Fatalf("rc file must source .bashrc and set PS1, got:\n%s", text)
	}
	if srcIdx > psIdx {
		t.Errorf("PS1 is set before ~/.bashrc is sourced, so the marker would be overwritten:\n%s", text)
	}
	// The original prompt has to survive; we prepend, never replace.
	if !strings.Contains(text, `"$PS1"`) {
		t.Errorf("rc file must preserve the user's existing PS1:\n%s", text)
	}
	if len(argv) != 2 || argv[0] != "--rcfile" {
		t.Errorf("bash needs --rcfile argv, got %v", argv)
	}
}

// zsh has no --rcfile, so it is driven by ZDOTDIR; the generated .zshrc must chain
// back to the user's real one or their whole configuration vanishes.
func TestRCFileZshUsesZDOTDIRAndChains(t *testing.T) {
	dir := t.TempDir()
	path, argv, env, err := RCFile(dir, Zsh, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if argv != nil {
		t.Errorf("zsh takes no extra argv, got %v", argv)
	}
	if filepath.Base(path) != ".zshrc" {
		t.Errorf("zsh rc file must be named .zshrc, got %q", path)
	}

	var sawZDotDir bool
	for _, e := range env {
		if strings.HasPrefix(e, "ZDOTDIR=") {
			sawZDotDir = true
		}
	}
	if !sawZDotDir {
		t.Errorf("zsh needs ZDOTDIR set, got %v", env)
	}

	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "CS_REAL_ZDOTDIR") {
		t.Errorf("generated .zshrc must chain to the user's real one:\n%s", body)
	}
}

func TestRCFileRestoresBackgroundOnExit(t *testing.T) {
	dir := t.TempDir()
	path, _, _, err := RCFile(dir, Bash, Options{})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(path)
	// The launcher execs and is gone, so only the shell itself can undo the tint.
	if !strings.Contains(string(body), "trap") {
		t.Errorf("rc file must restore the terminal background on exit:\n%s", body)
	}
}

func TestRCFileHonoursNoTint(t *testing.T) {
	dir := t.TempDir()
	path, _, _, err := RCFile(dir, Bash, Options{NoTint: true})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(path)
	if strings.Contains(string(body), "trap") {
		t.Errorf("--no-tint must not install a restore trap:\n%s", body)
	}
}

func TestUnknownShellGetsNoRCFile(t *testing.T) {
	path, argv, env, err := RCFile(t.TempDir(), Other, Options{})
	if err != nil || path != "" || argv != nil || env != nil {
		t.Fatalf("an unrecognised shell must be launched plainly, got %q %v %v %v", path, argv, env, err)
	}
}

func TestTintAndTitleRespectOptions(t *testing.T) {
	if Tint(Options{}) == "" {
		t.Error("tint is on by default")
	}
	if Tint(Options{NoTint: true}) != "" {
		t.Error("--no-tint must suppress the tint")
	}
	if !strings.Contains(Title(Options{Label: "some-cli"}), "some-cli") {
		t.Error("title should carry the label")
	}
	if Title(Options{NoTitle: true}) != "" {
		t.Error("--no-title must suppress the title")
	}
}

// Falling back to /tmp would put a file that shapes how a shell starts in a
// world-writable directory.
func TestRuntimeDirRefusesToFallBackToTmp(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	if _, err := RuntimeDir(); err == nil {
		t.Fatal("an unset XDG_RUNTIME_DIR must be an error, not a /tmp fallback")
	}

	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	got, err := RuntimeDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != "/run/user/1000/netjail" {
		t.Errorf("RuntimeDir = %q", got)
	}
}
