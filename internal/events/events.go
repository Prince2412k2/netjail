// Package events carries the sanitized record of what the proxy decided.
//
// The privacy guarantee is structural, not a matter of discipline. This package
// imports nothing from net/http and has no access to a request, a header, or a
// body — so there is no code path by which a query string, an Authorization
// header or a cookie could reach a log file, because the types here cannot hold
// one. The only way to build an Event's Path is through a function that takes an
// already-normalized path, and cspolicy.NormalizePath removes the query before
// any of this is reached.
//
// If you find yourself wanting to add a field here that carries request content,
// that is the signal to stop: it belongs behind an explicit, off-by-default
// debugging mode with its own file and its own warning, not in the event stream.
package events

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/gateway/netjail/internal/cspolicy"
)

// Outcome glyphs. Filled means the request went through; hollow means it was
// refused. Distinguishable without colour, on purpose — see Display.
const (
	allowedDot = "●"
	blockedDot = "○"
)

// Line prefixes. The shield marks TLS; plain HTTP gets whitespace of the same
// width so that both kinds of line start in the same column and a wall of them
// reads as one column of hosts rather than a ragged edge.
//
// The shield is U+1F6E1 followed by U+FE0F, which requests emoji presentation and
// so occupies two cells in any terminal that honours it — hence four spaces to
// match, two for the glyph and two for the gap.
const (
	shieldPrefix = "\U0001F6E1\uFE0F  "
	plainPrefix  = "    "
	prefixWidth  = 4
)

// Decision is the coarse outcome, kept separate from Reason so that a display can
// colour a line without interpreting every reason string.
type Decision string

const (
	Allow Decision = "allow"
	Block Decision = "block"
)

// Event is one proxy decision. Every field is safe to persist.
//
// Deliberately absent, and not to be added: query parameters, fragments, request
// or response bodies, any header, byte counts that could leak body size, and the
// raw URL.
type Event struct {
	Timestamp time.Time       `json:"timestamp"`
	Secure    bool            `json:"secure"`
	Host      string          `json:"host"`
	Path      string          `json:"path"`
	Method    string          `json:"method,omitempty"`
	Decision  Decision        `json:"decision"`
	Reason    cspolicy.Reason `json:"reason"`
	PolicyVer string          `json:"policy_version,omitempty"`
}

// New builds an Event.
//
// path must already have been through cspolicy.NormalizePath. As a backstop
// against a future caller that forgets, anything from the first '?' or '#' is
// discarded here too: two cheap checks are worth more than one assumption about
// every call site that will ever exist.
func New(secure bool, host, path, method string, d cspolicy.Decision, policyVer string) Event {
	decision := Block
	if d.Allow {
		decision = Allow
	}
	return Event{
		Timestamp: time.Now().UTC(),
		Secure:    secure,
		Host:      strings.ToLower(host),
		Path:      stripQuery(path),
		Method:    method,
		Decision:  decision,
		Reason:    d.Reason,
		PolicyVer: policyVer,
	}
}

// stripQuery is the last line of defence for the privacy guarantee.
func stripQuery(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

// MarshalLine renders the event as one JSON line, ready for the log file or the
// event socket.
func (e Event) MarshalLine() []byte {
	b, err := json.Marshal(e)
	if err != nil {
		// The struct is fixed and contains only marshalable types, so this cannot
		// happen; emitting a minimal valid record beats dropping the event and
		// leaving no trace that a decision was made.
		return []byte(fmt.Sprintf(`{"timestamp":%q,"decision":"block","reason":"proxy_error"}`+"\n",
			e.Timestamp.Format(time.RFC3339Nano)))
	}
	return append(b, '\n')
}

// Display is the minimal one-line rendering: an optional shield for TLS, the host
// and path, and a dot for the outcome.
//
// The shield and the dot are the whole vocabulary. There is no [PASS] or [BLOCK]
// text in this mode, because the point is that a wall of these lines stays readable
// and a refusal stands out.
//
// The dot differs in *shape* as well as colour — filled for allowed, hollow for
// blocked. Colour alone was the original design and it failed the first time someone
// copied the output into a message: the escapes are stripped, every line becomes
// identical, and the log stops meaning anything. The same applies to a pipe, a file,
// and to anyone who cannot distinguish red from green.
func (e Event) Display(color bool, maxWidth int) string {
	const (
		green = "\033[32m"
		red   = "\033[31m"
		reset = "\033[0m"
	)

	var b strings.Builder
	if e.Secure {
		b.WriteString(shieldPrefix)
	} else {
		b.WriteString(plainPrefix)
	}

	target := e.Host + e.Path
	if maxWidth > 0 {
		// Reserve the prefix, which is now the same width either way, plus the
		// trailing " ●".
		target = middleTruncate(target, maxWidth-prefixWidth-2)
	}
	b.WriteString(target)
	b.WriteString(" ")

	dot, c := allowedDot, green
	if e.Decision != Allow {
		dot, c = blockedDot, red
	}
	if !color {
		b.WriteString(dot)
		return b.String()
	}
	b.WriteString(c + dot + reset)
	return b.String()
}

// Verbose is the detailed rendering: time, outcome, method, target, and the reason
// for a block. Still never a query string.
func (e Event) Verbose(color bool) string {
	const (
		green = "\033[32m"
		red   = "\033[31m"
		dim   = "\033[2m"
		reset = "\033[0m"
	)

	word, c := "PASS ", green
	if e.Decision != Allow {
		word, c = "BLOCK", red
	}
	if color {
		word = c + word + reset
	}

	line := fmt.Sprintf("%s %s %-6s %s%s",
		e.Timestamp.Local().Format("15:04:05"), word, e.Method, e.Host, e.Path)

	if e.Decision != Allow {
		reason := string(e.Reason)
		if color {
			reason = dim + reason + reset
		}
		line += "  " + reason
	}
	return line
}

// middleTruncate shortens s to n runes, eliding the middle so that both the host
// and the end of the path stay visible — which is where the meaning usually is.
func middleTruncate(s string, n int) string {
	r := []rune(s)
	if n <= 0 || len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	keep := n - 1 // room for the ellipsis
	head := keep / 2
	tail := keep - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}
