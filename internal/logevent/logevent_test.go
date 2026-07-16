package logevent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gateway/netjail/internal/api"
)

func TestJSONLSinkConnRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONLSink(&buf)

	now := time.Date(2026, 7, 16, 12, 34, 56, 0, time.UTC)
	ev := api.ConnEvent{
		TimeUnixNano: now.UnixNano(),
		Domain:       "api.anthropic.com",
		SNI:          "api.anthropic.com",
		ALPN:         "h2",
		IP:           "160.79.104.10",
		Port:         443,
		Action:       api.ActionAllow,
		RunID:        "run-1",
	}
	sink.Conn(ev)

	line := strings.TrimSpace(buf.String())
	var got jsonlConn
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if got.Domain != ev.Domain || got.IP != ev.IP || got.Port != ev.Port ||
		got.Action != ev.Action || got.SNI != ev.SNI || got.ALPN != ev.ALPN || got.RunID != ev.RunID {
		t.Fatalf("round-trip mismatch: got %+v, want fields from %+v", got, ev)
	}
	if got.Timestamp != now.Format(time.RFC3339Nano) {
		t.Fatalf("timestamp = %q, want %q", got.Timestamp, now.Format(time.RFC3339Nano))
	}

	// verify all 5 core fields per FR-012 are present as top-level keys
	var raw map[string]any
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		t.Fatalf("unmarshal raw: %v", err)
	}
	for _, key := range []string{"timestamp", "domain", "ip", "port", "action", "sni", "alpn", "run_id"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("missing JSON key %q in %s", key, line)
		}
	}
}

func TestJSONLSinkDNSRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONLSink(&buf)

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ev := api.DNSEvent{
		TimeUnixNano: now.UnixNano(),
		Domain:       "example.com",
		IPs:          []string{"1.2.3.4", "1.2.3.5"},
		RunID:        "run-2",
	}
	sink.DNS(ev)

	var got jsonlDNS
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Domain != ev.Domain || len(got.IPs) != 2 || got.IPs[0] != "1.2.3.4" || got.RunID != ev.RunID {
		t.Fatalf("round-trip mismatch: got %+v", got)
	}
	if got.Timestamp != now.Format(time.RFC3339Nano) {
		t.Fatalf("timestamp = %q, want %q", got.Timestamp, now.Format(time.RFC3339Nano))
	}
}

func TestTermSinkAllowBlockDNS(t *testing.T) {
	tests := []struct {
		name string
		run  func(sink api.EventSink)
		want string
	}{
		{
			name: "allow no sni diff",
			run: func(sink api.EventSink) {
				sink.Conn(api.ConnEvent{Domain: "api.anthropic.com", SNI: "api.anthropic.com", IP: "160.79.104.10", Port: 443, Action: api.ActionAllow})
			},
			want: "ALLOW api.anthropic.com 160.79.104.10:443",
		},
		{
			name: "allow with differing sni",
			run: func(sink api.EventSink) {
				sink.Conn(api.ConnEvent{Domain: "example.com", SNI: "other.example.net", IP: "1.2.3.4", Port: 443, Action: api.ActionAllow})
			},
			want: "ALLOW example.com 1.2.3.4:443 sni=other.example.net",
		},
		{
			name: "block with sni",
			run: func(sink api.EventSink) {
				sink.Conn(api.ConnEvent{SNI: "evil.example.com", IP: "9.9.9.9", Port: 443, Action: api.ActionBlock})
			},
			want: "BLOCK evil.example.com:443",
		},
		{
			name: "block ip only",
			run: func(sink api.EventSink) {
				sink.Conn(api.ConnEvent{IP: "9.9.9.9", Port: 443, Action: api.ActionBlock})
			},
			want: "BLOCK 9.9.9.9:443",
		},
		{
			name: "dns",
			run: func(sink api.EventSink) {
				sink.DNS(api.DNSEvent{Domain: "example.com", IPs: []string{"1.2.3.4"}})
			},
			want: "DNS example.com -> 1.2.3.4",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			sink := NewTermSink(&buf, false)
			tc.run(sink)
			got := strings.TrimSpace(buf.String())
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTermSinkNonTTYDisablesColor(t *testing.T) {
	var buf bytes.Buffer
	sink := NewTermSink(&buf, true) // request color, but buf is not a *os.File
	sink.Conn(api.ConnEvent{Domain: "example.com", IP: "1.2.3.4", Port: 443, Action: api.ActionAllow})
	got := buf.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("expected no ANSI codes for non-TTY writer, got %q", got)
	}
}

func TestMultiSinkFanOut(t *testing.T) {
	var a, b bytes.Buffer
	sink := MultiSink(NewJSONLSink(&a), NewJSONLSink(&b))

	ev := api.ConnEvent{Domain: "example.com", IP: "1.2.3.4", Port: 443, Action: api.ActionAllow}
	sink.Conn(ev)
	sink.DNS(api.DNSEvent{Domain: "example.com", IPs: []string{"1.2.3.4"}})

	if a.String() == "" || b.String() == "" {
		t.Fatalf("expected both sinks to receive events: a=%q b=%q", a.String(), b.String())
	}
	if a.String() != b.String() {
		t.Fatalf("expected both sinks to receive identical output: a=%q b=%q", a.String(), b.String())
	}
	// two lines each (one conn, one dns)
	if n := strings.Count(a.String(), "\n"); n != 2 {
		t.Fatalf("expected 2 lines, got %d: %q", n, a.String())
	}
}

func TestJSONLSinkConcurrentWrites(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONLSink(&buf)

	const goroutines = 50
	var wg sync.WaitGroup
	wg.Add(goroutines * 2)
	for i := 0; i < goroutines; i++ {
		go func(i int) {
			defer wg.Done()
			sink.Conn(api.ConnEvent{Domain: "example.com", IP: "1.2.3.4", Port: 443, Action: api.ActionAllow, RunID: "r"})
		}(i)
		go func(i int) {
			defer wg.Done()
			sink.DNS(api.DNSEvent{Domain: "example.com", IPs: []string{"1.2.3.4"}, RunID: "r"})
		}(i)
	}
	wg.Wait()

	scanner := bufio.NewScanner(&buf)
	lines := 0
	for scanner.Scan() {
		lines++
		var raw map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
			t.Fatalf("corrupted/interleaved line %d: %v (%q)", lines, err, scanner.Text())
		}
	}
	if lines != goroutines*2 {
		t.Fatalf("expected %d lines, got %d", goroutines*2, lines)
	}
}

func TestMultiSinkConcurrentWrites(t *testing.T) {
	var a, b bytes.Buffer
	sink := MultiSink(NewJSONLSink(&a), NewTermSink(&b, false))

	const goroutines = 30
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			sink.Conn(api.ConnEvent{Domain: "example.com", IP: "1.2.3.4", Port: 443, Action: api.ActionAllow})
		}()
	}
	wg.Wait()

	if n := strings.Count(a.String(), "\n"); n != goroutines {
		t.Fatalf("jsonl: expected %d lines, got %d", goroutines, n)
	}
	if n := strings.Count(b.String(), "\n"); n != goroutines {
		t.Fatalf("term: expected %d lines, got %d", goroutines, n)
	}
}

func TestDefaultLogPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)

	got := DefaultLogPath(1234)
	want := filepath.Join(dir, ".local", "state", "netjail", "1234.jsonl")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	info, err := os.Stat(filepath.Dir(got))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("expected directory at %q", filepath.Dir(got))
	}
}
