// Package ui renders the terminal output for netjail: the status table, the check
// results, and (from M4) the live request log.
//
// Colour is disabled whenever stdout is not a terminal or NO_COLOR is set, so
// piping netjail output into a file or a pipeline yields plain text.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	green  = "\033[32m"
	red    = "\033[31m"
	yellow = "\033[33m"
	dim    = "\033[2m"
	bold   = "\033[1m"
	reset  = "\033[0m"
)

// UI writes formatted output to a destination, colourising only when appropriate.
type UI struct {
	w     io.Writer
	color bool
}

// New returns a UI for w, auto-detecting colour support.
func New(w io.Writer) *UI {
	return &UI{w: w, color: supportsColor(w)}
}

func supportsColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// Color reports whether this UI is emitting ANSI, so callers that render their own
// lines make the same choice.
func (u *UI) Color() bool { return u.color }

func (u *UI) paint(color, s string) string {
	if !u.color {
		return s
	}
	return color + s + reset
}

// StatusLine prints one aligned "label  value  detail" row for netjail status.
func (u *UI) StatusLine(label, value, detail string, ok bool) {
	color := green
	if !ok {
		color = red
	}
	fmt.Fprintf(u.w, "%-16s%s", label, u.paint(color, pad(value, 14)))
	if detail != "" {
		fmt.Fprint(u.w, u.paint(dim, detail))
	}
	fmt.Fprintln(u.w)
}

// CheckLine prints one containment check result.
func (u *UI) CheckLine(name, status, detail string) {
	var mark, color string
	switch status {
	case "pass":
		mark, color = "ok  ", green
	case "fail":
		mark, color = "FAIL", red
	default:
		mark, color = "skip", yellow
	}
	fmt.Fprintf(u.w, "  %s  %s\n", u.paint(color, mark), pad(name, 38))
	if detail != "" {
		fmt.Fprintf(u.w, "        %s\n", u.paint(dim, detail))
	}
}

// Good, Warn and Bad print a single summary line.
func (u *UI) Good(s string) { fmt.Fprintln(u.w, u.paint(green, s)) }
func (u *UI) Warn(s string) { fmt.Fprintln(u.w, u.paint(yellow, s)) }
func (u *UI) Bad(s string)  { fmt.Fprintln(u.w, u.paint(bold+red, s)) }

func pad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}
