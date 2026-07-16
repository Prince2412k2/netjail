package ipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/gateway/netjail/internal/api"
)

func skipUnlessRootAndGroup(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("skipping root-gated test: not running as root")
	}
	if _, err := user.LookupGroup("netjail"); err != nil {
		t.Skip("skipping root-gated test: \"netjail\" group does not exist")
	}
}

func tempSocketPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "netjaild.sock")
}

// --- framing unit tests ---

func TestEncodeDecodeRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	req := api.SetupRequest{Binary: "curl", Mode: api.ModeEnforce}
	if err := Encode(&buf, api.MsgSetup, req); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	typ, body, err := Decode(&buf)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if typ != api.MsgSetup {
		t.Fatalf("got type %d, want MsgSetup", typ)
	}
	var got api.SetupRequest
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if !reflect.DeepEqual(got, req) {
		t.Fatalf("got %+v, want %+v", got, req)
	}
}

func TestDecodeMultipleMessagesOneStream(t *testing.T) {
	var buf bytes.Buffer
	if err := Encode(&buf, api.MsgPS, api.PSRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := Encode(&buf, api.MsgSetup, api.SetupRequest{Binary: "b"}); err != nil {
		t.Fatal(err)
	}

	typ1, _, err := Decode(&buf)
	if err != nil || typ1 != api.MsgPS {
		t.Fatalf("first message: typ=%d err=%v", typ1, err)
	}
	typ2, body2, err := Decode(&buf)
	if err != nil || typ2 != api.MsgSetup {
		t.Fatalf("second message: typ=%d err=%v", typ2, err)
	}
	var req api.SetupRequest
	if err := json.Unmarshal(body2, &req); err != nil {
		t.Fatal(err)
	}
	if req.Binary != "b" {
		t.Fatalf("got binary %q, want %q", req.Binary, "b")
	}
}

// partialReader dribbles out bytes n at a time to exercise io.ReadFull's looping.
type partialReader struct {
	data []byte
	n    int
}

func (p *partialReader) Read(out []byte) (int, error) {
	if len(p.data) == 0 {
		return 0, io.EOF
	}
	k := p.n
	if k > len(out) {
		k = len(out)
	}
	if k > len(p.data) {
		k = len(p.data)
	}
	if k == 0 {
		k = 1
	}
	n := copy(out, p.data[:k])
	p.data = p.data[n:]
	return n, nil
}

func TestDecodeHandlesPartialReads(t *testing.T) {
	var buf bytes.Buffer
	if err := Encode(&buf, api.MsgPSResp, api.PSResponse{Runs: []api.TrackedProc{{PID: 1, Binary: "x"}}}); err != nil {
		t.Fatal(err)
	}

	pr := &partialReader{data: buf.Bytes(), n: 3}
	typ, body, err := Decode(pr)
	if err != nil {
		t.Fatalf("Decode with partial reads: %v", err)
	}
	if typ != api.MsgPSResp {
		t.Fatalf("got type %d, want MsgPSResp", typ)
	}
	var resp api.PSResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Runs) != 1 || resp.Runs[0].Binary != "x" {
		t.Fatalf("got %+v", resp)
	}
}

func TestDecodeRejectsOversizedFrame(t *testing.T) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], maxFrameLen+1)
	r := bytes.NewReader(lenBuf[:])
	_, _, err := Decode(r)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got err %v, want ErrFrameTooLarge", err)
	}
}

func TestDecodeEOFOnEmptyStream(t *testing.T) {
	_, _, err := Decode(bytes.NewReader(nil))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("got err %v, want io.EOF", err)
	}
}

// --- server/client round trip over a real unix socket ---

func startTestServer(t *testing.T, handler Handler) (*Server, string) {
	t.Helper()
	path := tempSocketPath(t)

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &Server{ln: ln.(*net.UnixListener), path: path}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		srv.Serve(ctx, handler)
		close(done)
	}()

	t.Cleanup(func() {
		cancel()
		srv.Close()
		<-done
	})

	return srv, path
}

func echoHandler(cred PeerCred, typ api.MsgType, body []byte) (api.MsgType, any) {
	switch typ {
	case api.MsgSetup:
		var req api.SetupRequest
		json.Unmarshal(body, &req)
		return api.MsgSetupResp, api.SetupResponse{RunID: "run-" + req.Binary, CgroupID: "cg1"}
	case api.MsgPS:
		return api.MsgPSResp, api.PSResponse{Runs: []api.TrackedProc{{PID: cred.PID, Binary: "tracked"}}}
	default:
		return api.MsgError, api.SetupResponse{Err: "unknown message type"}
	}
}

func TestClientSetupRoundTrip(t *testing.T) {
	_, path := startTestServer(t, echoHandler)

	c, err := Dial(path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	resp, err := c.Setup(api.SetupRequest{Binary: "curl", Mode: api.ModeEnforce})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if resp.RunID != "run-curl" || resp.CgroupID != "cg1" {
		t.Fatalf("got %+v", resp)
	}
}

func TestClientPSRoundTrip(t *testing.T) {
	_, path := startTestServer(t, echoHandler)

	c, err := Dial(path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	resp, err := c.PS()
	if err != nil {
		t.Fatalf("PS: %v", err)
	}
	if len(resp.Runs) != 1 || resp.Runs[0].Binary != "tracked" {
		t.Fatalf("got %+v", resp)
	}
	// The PID in the response came from SO_PEERCRED, so it must be our own process's PID.
	if resp.Runs[0].PID != os.Getpid() {
		t.Fatalf("peer PID %d != our PID %d", resp.Runs[0].PID, os.Getpid())
	}
}

func TestClientMultipleRequestsOneConn(t *testing.T) {
	_, path := startTestServer(t, echoHandler)

	c, err := Dial(path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	if _, err := c.Setup(api.SetupRequest{Binary: "a"}); err != nil {
		t.Fatalf("first Setup: %v", err)
	}
	if _, err := c.PS(); err != nil {
		t.Fatalf("PS after Setup on same conn: %v", err)
	}
}

// --- Ping classification ---

func TestPingDaemonDown(t *testing.T) {
	path := tempSocketPath(t) // never listened on
	err := Ping(path)
	if !errors.Is(err, ErrDaemonUnreachable) {
		t.Fatalf("got %v, want ErrDaemonUnreachable", err)
	}
}

func TestPingPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses unix socket permission checks")
	}

	path := tempSocketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	if err := os.Chmod(path, 0000); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	err = Ping(path)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("got %v, want ErrPermissionDenied", err)
	}
}

func TestPingSuccess(t *testing.T) {
	_, path := startTestServer(t, echoHandler)
	if err := Ping(path); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

// --- socket permission gate (root-gated) ---

func TestListenSetsOwnerAndMode(t *testing.T) {
	skipUnlessRootAndGroup(t)

	path := tempSocketPath(t)
	srv, err := Listen(path)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if fi.Mode().Perm() != 0660 {
		t.Fatalf("got mode %v, want 0660", fi.Mode().Perm())
	}

	grp, err := user.LookupGroup("netjail")
	if err != nil {
		t.Fatalf("lookup group: %v", err)
	}
	sysStat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("could not read raw stat_t for socket file")
	}
	if sysStat.Uid != 0 {
		t.Fatalf("got owner uid %d, want 0 (root)", sysStat.Uid)
	}
	wantGid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		t.Fatalf("parsing netjail gid: %v", err)
	}
	if int(sysStat.Gid) != wantGid {
		t.Fatalf("got group gid %d, want %d (netjail)", sysStat.Gid, wantGid)
	}
}

func TestListenRemovesStaleSocket(t *testing.T) {
	skipUnlessRootAndGroup(t)

	path := tempSocketPath(t)
	if err := os.WriteFile(path, []byte("stale"), 0644); err != nil {
		t.Fatalf("write stale file: %v", err)
	}

	srv, err := Listen(path)
	if err != nil {
		t.Fatalf("Listen over stale socket: %v", err)
	}
	defer srv.Close()
}

func TestListenMissingGroup(t *testing.T) {
	if os.Geteuid() == 0 {
		if _, err := user.LookupGroup("netjail"); err == nil {
			t.Skip("\"netjail\" group exists on this host; cannot exercise the missing-group path")
		}
	}

	path := tempSocketPath(t)
	_, err := Listen(path)
	if err == nil {
		t.Fatal("expected an error when the \"netjail\" group is absent")
	}
}

// --- context cancellation stops Serve ---

func TestServeStopsOnContextCancel(t *testing.T) {
	path := tempSocketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &Server{ln: ln.(*net.UnixListener), path: path}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, echoHandler) }()

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned error on cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after context cancel")
	}
}
