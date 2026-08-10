package events

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gateway/netjail/internal/cspolicy"
)

func testEvent(host string) Event {
	return New(true, host, "/p?token=secret", "GET",
		cspolicy.Decision{Allow: true, Reason: cspolicy.ReasonAllowed}, "v1")
}

func TestSinkWritesJSONL(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.Emit(testEvent("a.test"))
	s.Emit(testEvent("b.test"))

	body, err := os.ReadFile(LogPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(lines), body)
	}
	for _, line := range lines {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("line is not valid JSON: %v", err)
		}
	}
	// The privacy guarantee holds all the way to the file.
	if strings.Contains(string(body), "secret") || strings.Contains(string(body), "?") {
		t.Errorf("the log file leaked query material:\n%s", body)
	}
}

// The history file must not be world-readable: it records which hosts you reached.
func TestLogFileIsPrivate(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Emit(testEvent("a.test"))

	st, err := os.Stat(LogPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("log file mode is %o, want 600", perm)
	}
}

// `cs logs` subscribes over a unix socket: it gets the backlog, then every new
// event, without polling and without being affected by rotation.
func TestServeStreamsBacklogThenLive(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Two events before anyone is listening: these must still be delivered.
	s.Emit(testEvent("before1.test"))
	s.Emit(testEvent("before2.test"))

	stop := make(chan struct{})
	defer close(stop)
	go s.Serve(dir, stop)

	var conn net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err = net.Dial("unix", SocketPath(dir)); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("could not reach the event socket: %v", err)
	}
	defer conn.Close()

	br := bufio.NewReader(conn)
	readHost := func() string {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("reading event: %v", err)
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("bad event: %v", err)
		}
		return e.Host
	}

	if got := readHost(); got != "before1.test" {
		t.Errorf("first backlog event = %q, want before1.test", got)
	}
	if got := readHost(); got != "before2.test" {
		t.Errorf("second backlog event = %q, want before2.test", got)
	}

	// Now a live one.
	s.Emit(testEvent("live.test"))
	if got := readHost(); got != "live.test" {
		t.Errorf("live event = %q, want live.test", got)
	}
}

// The socket carries a record of everywhere the sandbox went, so it must be
// readable only by its owner.
func TestSocketIsPrivate(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	stop := make(chan struct{})
	defer close(stop)
	go s.Serve(dir, stop)

	var st os.FileInfo
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, err = os.Stat(SocketPath(dir)); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st == nil {
		t.Fatal("the socket was never created")
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("socket mode is %o, want 600", perm)
	}
}

// A stale socket from a killed daemon must not stop the next one from starting.
func TestServeReplacesStaleSocket(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(SocketPath(dir), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	stop := make(chan struct{})
	defer close(stop)
	errs := make(chan error, 1)
	go func() { errs <- s.Serve(dir, stop) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("unix", SocketPath(dir)); err == nil {
			c.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-errs:
		t.Fatalf("Serve failed rather than replacing the stale socket: %v", err)
	default:
		t.Fatal("the socket never became connectable")
	}
}

// A reader that stops reading must be dropped, never allowed to block a decision
// that has already been made.
func TestSlowReaderIsDroppedNotBlocking(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ch, _ := s.subscribe()
	_ = ch // deliberately never drained

	done := make(chan struct{})
	go func() {
		// Far more than the subscriber buffer holds.
		for i := 0; i < subscriberBuffer*3; i++ {
			s.Emit(testEvent("flood.test"))
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Emit blocked on a reader that stopped reading")
	}
}

func TestRotationKeepsTheLogBounded(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Force the rotation threshold rather than writing 16MB.
	s.mu.Lock()
	s.written = maxLogBytes
	s.mu.Unlock()

	s.Emit(testEvent("rotate.test"))

	if _, err := os.Stat(filepath.Join(dir, "events.jsonl.1")); err != nil {
		t.Errorf("expected a rotated file: %v", err)
	}
	// The live file must still be usable afterwards.
	s.Emit(testEvent("after.test"))
	body, err := os.ReadFile(LogPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "after.test") {
		t.Errorf("logging stopped working after rotation:\n%s", body)
	}
}
