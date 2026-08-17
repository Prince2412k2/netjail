package events

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
)

// maxLogBytes caps the JSONL history file. It rotates to a single .1 and never
// grows further: this is a developer's local audit trail, not an archive, and an
// unbounded file on a tmpfs runtime directory would eventually eat memory.
const maxLogBytes = 16 << 20

// replayDepth is how much history a newly attached `netjail logs` receives, so that
// running it just after a burst of requests still shows what happened.
const replayDepth = 200

// subscriberBuffer bounds how far behind one reader may fall. A reader that fills
// it is disconnected rather than allowed to block the proxy: dropping a log
// consumer is always preferable to stalling a request.
const subscriberBuffer = 256

// Sink records events. It is safe for concurrent use and never blocks a caller:
// every path either buffers or drops.
type Sink struct {
	mu      sync.Mutex
	file    *os.File
	written int64
	path    string

	ring    []Event
	ringPos int

	subs map[chan Event]struct{}
}

// NewSink opens the JSONL history file under dir, creating the directory.
//
// dir is expected to be under XDG_RUNTIME_DIR: per-user, mode 0700, on tmpfs, and
// cleared at logout. The caller resolves it; this package will not fall back to a
// world-writable location.
func NewSink(dir string) (*Sink, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("events: creating %s: %w", dir, err)
	}
	path := filepath.Join(dir, "events.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("events: opening %s: %w", path, err)
	}
	size := int64(0)
	if st, err := f.Stat(); err == nil {
		size = st.Size()
	}
	return &Sink{
		file:    f,
		written: size,
		path:    path,
		ring:    make([]Event, 0, replayDepth),
		subs:    make(map[chan Event]struct{}),
	}, nil
}

// Emit records one event. It never returns an error and never blocks: a proxy
// decision has already been made by the time this is called, and failing to log it
// must not change what happens to the request.
func (s *Sink) Emit(e Event) {
	line := e.MarshalLine()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.file != nil {
		if n, err := s.file.Write(line); err == nil {
			s.written += int64(n)
			if s.written >= maxLogBytes {
				s.rotateLocked()
			}
		}
	}

	// Ring buffer for replay to newly-attached readers.
	if len(s.ring) < cap(s.ring) {
		s.ring = append(s.ring, e)
	} else {
		s.ring[s.ringPos] = e
		s.ringPos = (s.ringPos + 1) % cap(s.ring)
	}

	for ch := range s.subs {
		select {
		case ch <- e:
		default:
			// Reader is too slow. Disconnect it rather than block or grow without
			// bound; it will see the gap as a closed stream and can reattach.
			close(ch)
			delete(s.subs, ch)
		}
	}
}

// rotateLocked moves the current file aside. Caller holds the lock.
func (s *Sink) rotateLocked() {
	s.file.Close()
	_ = os.Rename(s.path, s.path+".1")

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		// Losing the history file is survivable; losing the live stream is not.
		s.file = nil
		return
	}
	s.file = f
	s.written = 0
}

// history returns the ring contents in chronological order.
func (s *Sink) history() []Event {
	out := make([]Event, 0, len(s.ring))
	if len(s.ring) < cap(s.ring) {
		return append(out, s.ring...)
	}
	out = append(out, s.ring[s.ringPos:]...)
	return append(out, s.ring[:s.ringPos]...)
}

// subscribe registers a reader and returns its channel plus the replay backlog.
func (s *Sink) subscribe() (<-chan Event, []Event) {
	ch := make(chan Event, subscriberBuffer)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.subs[ch] = struct{}{}
	return ch, s.history()
}

func (s *Sink) unsubscribe(ch <-chan Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.subs {
		if (<-chan Event)(c) == ch {
			delete(s.subs, c)
			return
		}
	}
}

// Close flushes and closes the history file.
func (s *Sink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

// Serve accepts `netjail logs` connections on a unix socket and streams events to them.
//
// A socket rather than a tailed file: readers get the backlog and then every new
// event without polling, and log rotation cannot make a reader silently miss
// anything. The socket is mode 0600 in the user's runtime directory, so only the
// owner can read the stream.
func (s *Sink) Serve(dir string, stop <-chan struct{}) error {
	path := filepath.Join(dir, "events.sock")
	// A stale socket from a killed daemon would make Listen fail; removing it is
	// safe because the runtime directory is per-user and single-owner.
	_ = os.Remove(path)

	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("events: listening on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return fmt.Errorf("events: securing %s: %w", path, err)
	}

	go func() {
		<-stop
		ln.Close()
		os.Remove(path)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stop:
				return nil
			default:
				return fmt.Errorf("events: accept: %w", err)
			}
		}
		go s.streamTo(conn)
	}
}

func (s *Sink) streamTo(conn net.Conn) {
	defer conn.Close()

	ch, backlog := s.subscribe()
	defer s.unsubscribe(ch)

	w := bufio.NewWriter(conn)
	for _, e := range backlog {
		if _, err := w.Write(e.MarshalLine()); err != nil {
			return
		}
	}
	if err := w.Flush(); err != nil {
		return
	}

	for e := range ch {
		if _, err := w.Write(e.MarshalLine()); err != nil {
			return
		}
		// Flush per event: this is a live tail, so latency matters far more than
		// syscall count at these volumes.
		if err := w.Flush(); err != nil {
			return
		}
	}
}

// SocketPath and LogPath report where the sink publishes, for netjail logs and netjail status.
func SocketPath(dir string) string { return filepath.Join(dir, "events.sock") }
func LogPath(dir string) string    { return filepath.Join(dir, "events.jsonl") }
