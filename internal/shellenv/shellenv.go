// Package shellenv prepares the environment a sandboxed command runs in, and the
// visual indicators that tell you a shell is sandboxed.
//
// The environment work is deliberately thin. Everything a normal process has —
// cwd, HOME, USER, PATH, TERM, the tty — is inherited untouched, because there is
// no mount or user namespace to lose it to. All this package adds is the proxy
// hints and the CA bundle pointers.
//
// Those additions are an optimisation, not a control. A tool that ignores
// HTTPS_PROXY, or a .bashrc that clobbers it, changes nothing about containment:
// the namespace redirects all port 80 and 443 traffic to the proxy regardless of
// what the environment says. Nothing here is load-bearing for security.
package shellenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gateway/netjail/internal/netconf"
)

// Marker is the environment variable a sandboxed process can test to discover it
// is contained. Shell prompts, scripts and CI checks use it.
const Marker = "NETJAIL"

// Options controls the visual indicators. The zero value is "everything on",
// because the failure mode of a missing indicator is a user who does not realise
// what they are running.
type Options struct {
	NoTint  bool   // suppress the OSC 11 background tint
	NoTitle bool   // suppress the OSC 0 window title
	Label   string // what to show in the title and prompt, e.g. "some-cli"
}

// Env returns the full environment for a sandboxed process: the caller's own
// environment with the proxy and CA variables layered on top.
//
// caBundle and caCert may be empty, in which case no CA variables are set. That is
// the correct behaviour before the CA exists: pointing a tool at a nonexistent
// bundle would break TLS verification outright rather than leave it alone.
func Env(base []string, c netconf.Config, caBundle, caCert string) []string {
	proxyURL := "http://" + c.HostAddr(c.HTTPPort)

	overrides := map[string]string{
		"HTTP_PROXY":  proxyURL,
		"http_proxy":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"https_proxy": proxyURL,
		// Loopback stays direct: the namespace has its own loopback, and sending
		// it through the proxy would break local tooling for no benefit.
		"NO_PROXY": "localhost,127.0.0.1,::1",
		"no_proxy": "localhost,127.0.0.1,::1",
		Marker:     "1",
	}

	if caBundle != "" {
		// One variable per ecosystem that reads its trust store from the
		// environment. None of these modify the host's trust configuration.
		for _, k := range []string{
			"SSL_CERT_FILE",      // OpenSSL, Go, most C programs
			"CURL_CA_BUNDLE",     // curl
			"REQUESTS_CA_BUNDLE", // python-requests
			"GIT_SSL_CAINFO",     // git
			"DENO_CERT",          // deno
			"CARGO_HTTP_CAINFO",  // cargo
			"AWS_CA_BUNDLE",      // aws cli
		} {
			overrides[k] = caBundle
		}
		// Set empty so OpenSSL does not fall back to the system directory and
		// silently ignore SSL_CERT_FILE.
		overrides["SSL_CERT_DIR"] = ""
	}
	if caCert != "" {
		// Node appends this to its built-in store rather than replacing it, so it
		// takes the bare CA rather than the full bundle.
		overrides["NODE_EXTRA_CA_CERTS"] = caCert
	}

	return merge(base, overrides)
}

// merge replaces any existing definition of the override keys and appends the
// rest, so the result never contains a duplicate key with a stale value.
func merge(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		key, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, replaced := overrides[key]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

// ---- visual indicators ------------------------------------------------------

// Terminal escapes. These are the only two indicators that survive a full-screen
// TUI: both are properties of the terminal itself rather than of the screen
// contents, so entering the alternate screen buffer does not clear them.
const (
	// tintOn sets the terminal's default background to a dark red. TUIs render
	// against the default background rather than replacing it, so the tint stays
	// visible underneath an AI coding agent, vim, htop and everything else.
	tintOn = "\033]11;#1a0d0d\007"
	// tintOff restores the terminal's configured background.
	tintOff = "\033]111\007"
)

// Tint returns the escape that tints the terminal background, or "" if disabled.
func Tint(o Options) string {
	if o.NoTint {
		return ""
	}
	return tintOn
}

// Title returns the escape that sets the window and tab title, or "" if disabled.
// The title is the second indicator that survives TUIs; most full-screen programs
// leave it alone, and the ones that set their own are rare.
func Title(o Options) string {
	if o.NoTitle {
		return ""
	}
	label := o.Label
	if label == "" {
		label = "shell"
	}
	return fmt.Sprintf("\033]0;[sandbox] %s\007", label)
}

// ---- shell integration ------------------------------------------------------

// ShellKind distinguishes the two shells that need different rc plumbing.
type ShellKind int

const (
	Bash ShellKind = iota
	Zsh
	Other
)

// DetectShell classifies a shell path. Anything unrecognised is Other, which means
// it is launched plainly with no prompt marker — the tint and title still apply.
func DetectShell(path string) ShellKind {
	switch filepath.Base(path) {
	case "bash":
		return Bash
	case "zsh":
		return Zsh
	default:
		return Other
	}
}

// RCFile writes an rc file that runs the user's own startup files first and only
// then decorates the prompt, so a sandboxed shell behaves exactly like a normal
// one. It returns the path, plus the extra argv the shell needs to use it.
//
// For bash that is `--rcfile <path>`; zsh has no equivalent flag and is driven by
// ZDOTDIR instead, so the caller gets an environment addition rather than argv.
//
// The file lives under the user's runtime directory with a stable name: it is
// regenerated on every launch, needs no cleanup, and is on tmpfs so it disappears
// at logout. Nothing here can be written by another user.
func RCFile(dir string, kind ShellKind, o Options) (rcPath string, argv []string, env []string, err error) {
	if kind == Other {
		return "", nil, nil, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, nil, fmt.Errorf("shellenv: creating %s: %w", dir, err)
	}

	var body strings.Builder
	body.WriteString("# generated by netjail; regenerated on every launch\n")

	switch kind {
	case Bash:
		// A non-login interactive bash reads ~/.bashrc; --rcfile replaces that, so
		// we have to source it ourselves to keep aliases, functions and PATH edits.
		body.WriteString("[ -f /etc/bash.bashrc ] && . /etc/bash.bashrc\n")
		body.WriteString("[ -f \"$HOME/.bashrc\" ] && . \"$HOME/.bashrc\"\n")
	case Zsh:
		// ZDOTDIR redirects every zsh startup file, so each one has to chain to the
		// real dotfile directory or the user loses their whole configuration.
		body.WriteString("[ -f \"${CS_REAL_ZDOTDIR:-$HOME}/.zshrc\" ] && . \"${CS_REAL_ZDOTDIR:-$HOME}/.zshrc\"\n")
	}

	// The prompt marker is applied after the user's files, because they set PS1
	// and would otherwise overwrite it.
	if kind == Bash {
		body.WriteString(`PS1='\[\033[1;31m\][sandbox]\[\033[0m\] '"$PS1"` + "\n")
	} else {
		body.WriteString(`PROMPT='%F{red}%B[sandbox]%b%f '"$PROMPT"` + "\n")
	}

	// Restoring the background on exit has to happen from inside the shell: the
	// launcher execs and is gone, so it has no chance to clean up afterwards.
	if !o.NoTint {
		body.WriteString("trap 'printf \"" + escapeForShell(tintOff) + "\"' EXIT\n")
	}

	name := "sandbox.bashrc"
	if kind == Zsh {
		name = ".zshrc"
	}
	rcPath = filepath.Join(dir, name)
	if err := os.WriteFile(rcPath, []byte(body.String()), 0o600); err != nil {
		return "", nil, nil, fmt.Errorf("shellenv: writing %s: %w", rcPath, err)
	}

	switch kind {
	case Bash:
		return rcPath, []string{"--rcfile", rcPath}, nil, nil
	default:
		// Preserve the user's real ZDOTDIR so the generated .zshrc can chain to it.
		real := os.Getenv("ZDOTDIR")
		if real == "" {
			real = os.Getenv("HOME")
		}
		return rcPath, nil, []string{"ZDOTDIR=" + dir, "CS_REAL_ZDOTDIR=" + real}, nil
	}
}

// escapeForShell renders a control-character string as printf escapes so it can be
// embedded in single quotes inside the generated rc file.
func escapeForShell(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "\\%03o", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// RuntimeDir returns the per-user runtime directory for netjail state.
//
// It refuses to fall back to /tmp: a world-writable directory is the wrong place
// for a file that shapes how a shell starts, and an unset XDG_RUNTIME_DIR is a
// broken session rather than something to work around.
func RuntimeDir() (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		return "", fmt.Errorf("shellenv: XDG_RUNTIME_DIR is not set; refusing to fall back to a world-writable directory")
	}
	return filepath.Join(base, "netjail"), nil
}
