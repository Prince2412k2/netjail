// Package logevent implements api.EventSink: a JSONL file sink, a human-readable
// terminal sink, and a fan-out multi-sink, per FR-011/FR-012/FR-012a/FR-013.
package logevent

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gateway/netjail/internal/api"
)

// jsonlConn/jsonlDNS are the wire shapes for the JSONL log. FR-012 requires the five
// core fields (timestamp, domain, ip, port, action) on every connection record; sni,
// alpn, and run_id are additional context per FR-012a.
type jsonlConn struct {
	Timestamp string `json:"timestamp"`
	Domain    string `json:"domain"`
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Action    string `json:"action"`
	SNI       string `json:"sni"`
	ALPN      string `json:"alpn"`
	RunID     string `json:"run_id"`
}

type jsonlDNS struct {
	Timestamp string   `json:"timestamp"`
	Domain    string   `json:"domain"`
	IPs       []string `json:"ips"`
	Err       string   `json:"err"`
	RunID     string   `json:"run_id"`
}

type jsonlSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewJSONLSink returns an api.EventSink that writes one JSON object per line to w.
// Safe for concurrent use.
func NewJSONLSink(w io.Writer) api.EventSink {
	return &jsonlSink{w: w}
}

func (s *jsonlSink) Conn(e api.ConnEvent) {
	rec := jsonlConn{
		Timestamp: formatTime(e.TimeUnixNano),
		Domain:    e.Domain,
		IP:        e.IP,
		Port:      e.Port,
		Action:    e.Action,
		SNI:       e.SNI,
		ALPN:      e.ALPN,
		RunID:     e.RunID,
	}
	s.writeLine(rec)
}

func (s *jsonlSink) DNS(e api.DNSEvent) {
	rec := jsonlDNS{
		Timestamp: formatTime(e.TimeUnixNano),
		Domain:    e.Domain,
		IPs:       e.IPs,
		Err:       e.Err,
		RunID:     e.RunID,
	}
	s.writeLine(rec)
}

func (s *jsonlSink) writeLine(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return // record shapes are fixed structs; marshal cannot fail
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	s.w.Write(b)
}

func formatTime(unixNano int64) string {
	return time.Unix(0, unixNano).UTC().Format(time.RFC3339Nano)
}

// termSink prints human-readable ALLOW/BLOCK/DNS lines (FR-013).
type termSink struct {
	mu    sync.Mutex
	w     io.Writer
	color bool
}

const (
	colorGreen = "\x1b[32m"
	colorRed   = "\x1b[31m"
	colorBlue  = "\x1b[34m"
	colorReset = "\x1b[0m"
)

// NewTermSink returns an api.EventSink that prints human-readable lines to w. color
// requests ANSI coloring, but is forced off when w is not a terminal.
func NewTermSink(w io.Writer, color bool) api.EventSink {
	return &termSink{w: w, color: color && isTerminal(w)}
}

func isTerminal(w io.Writer) bool {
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

func (s *termSink) Conn(e api.ConnEvent) {
	var line string
	switch e.Action {
	case api.ActionAllow:
		host := e.Domain
		if host == "" {
			host = e.IP
		}
		line = fmt.Sprintf("ALLOW %s %s:%d", host, e.IP, e.Port)
		if e.SNI != "" && e.SNI != e.Domain {
			line += fmt.Sprintf(" sni=%s", e.SNI)
		}
		line = s.colorize(colorGreen, line)
	default:
		host := e.SNI
		if host == "" {
			host = e.Domain
		}
		if host == "" {
			host = e.IP
		}
		line = fmt.Sprintf("BLOCK %s:%d", host, e.Port)
		line = s.colorize(colorRed, line)
	}
	s.writeLine(line)
}

func (s *termSink) DNS(e api.DNSEvent) {
	var line string
	if e.Err != "" {
		line = fmt.Sprintf("DNS %s -> error: %s", e.Domain, e.Err)
	} else {
		ips := ""
		for i, ip := range e.IPs {
			if i > 0 {
				ips += ", "
			}
			ips += ip
		}
		line = fmt.Sprintf("DNS %s -> %s", e.Domain, ips)
	}
	s.writeLine(s.colorize(colorBlue, line))
}

func (s *termSink) colorize(color, line string) string {
	if !s.color {
		return line
	}
	return color + line + colorReset
}

func (s *termSink) writeLine(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintln(s.w, line)
}

// multiSink fans each event out to every wrapped sink.
type multiSink struct {
	sinks []api.EventSink
}

// MultiSink returns an api.EventSink that dispatches every event to all of sinks.
func MultiSink(sinks ...api.EventSink) api.EventSink {
	return &multiSink{sinks: sinks}
}

func (m *multiSink) Conn(e api.ConnEvent) {
	for _, s := range m.sinks {
		s.Conn(e)
	}
}

func (m *multiSink) DNS(e api.DNSEvent) {
	for _, s := range m.sinks {
		s.DNS(e)
	}
}

// DefaultLogPath returns the default JSONL log path for the run with the given pid,
// ensuring the containing directory exists.
func DefaultLogPath(pid int) string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	dir := filepath.Join(home, ".local", "state", "netjail")
	os.MkdirAll(dir, 0o755)
	return filepath.Join(dir, fmt.Sprintf("%d.jsonl", pid))
}
