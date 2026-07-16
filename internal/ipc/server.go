package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/gateway/netjail/internal/api"
)

// PeerCred is the kernel-verified identity of the process on the other end of a unix
// socket connection, obtained via SO_PEERCRED. Because it comes from the kernel, a
// client cannot forge it.
type PeerCred struct {
	PID int
	UID int
	GID int
}

// Server is a listening netjail IPC socket.
type Server struct {
	ln   *net.UnixListener
	path string
}

// Listen creates the netjail IPC unix socket at path, owned root:netjail, mode 0660
// (FR-002). A stale socket file at path is removed first. Returns an actionable error if
// the "netjail" group does not exist.
func Listen(path string) (*Server, error) {
	grp, err := user.LookupGroup("netjail")
	if err != nil {
		var unknown user.UnknownGroupError
		if errors.As(err, &unknown) {
			return nil, fmt.Errorf("ipc: group %q does not exist; create it (e.g. `groupadd netjail`) before starting netjaild: %w", "netjail", err)
		}
		return nil, fmt.Errorf("ipc: looking up group %q: %w", "netjail", err)
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return nil, fmt.Errorf("ipc: parsing gid for group %q: %w", "netjail", err)
	}

	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("ipc: removing stale socket %s: %w", path, err)
	}

	addr, err := net.ResolveUnixAddr("unix", path)
	if err != nil {
		return nil, fmt.Errorf("ipc: resolving socket path %s: %w", path, err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("ipc: listening on %s: %w", path, err)
	}

	if err := os.Chown(path, 0, gid); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, fmt.Errorf("ipc: chown %s to root:netjail: %w", path, err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, fmt.Errorf("ipc: chmod %s to 0660: %w", path, err)
	}

	return &Server{ln: ln, path: path}, nil
}

// Addr returns the filesystem path of the listening socket.
func (s *Server) Addr() string { return s.path }

// Close stops accepting connections and removes the socket file.
func (s *Server) Close() error {
	err := s.ln.Close()
	if rmErr := os.Remove(s.path); rmErr != nil && !os.IsNotExist(rmErr) {
		if err == nil {
			err = rmErr
		}
	}
	return err
}

// Handler processes one request from a peer identified by cred, and returns the
// response's message type and body (marshaled with Encode).
type Handler func(cred PeerCred, typ api.MsgType, body []byte) (api.MsgType, any)

// Serve accepts connections until ctx is canceled or the listener is closed, dispatching
// each request on each connection to handler. Every connection is served in its own
// goroutine and may carry multiple sequential requests.
func (s *Server) Serve(ctx context.Context, handler Handler) error {
	var wg sync.WaitGroup
	defer wg.Wait()

	go func() {
		<-ctx.Done()
		s.ln.Close()
	}()

	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("ipc: accept: %w", err)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			serveConn(conn, handler)
		}()
	}
}

func serveConn(conn *net.UnixConn, handler Handler) {
	cred, err := peerCred(conn)
	if err != nil {
		return
	}

	for {
		typ, body, err := Decode(conn)
		if err != nil {
			return // EOF (peer done) or a framing error; either way, stop serving this conn
		}

		respType, respBody := handler(cred, typ, body)
		if err := Encode(conn, respType, respBody); err != nil {
			return
		}
	}
}

// peerCred reads the kernel-verified credentials of the process on the other end of
// conn via SO_PEERCRED.
func peerCred(conn *net.UnixConn) (PeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("ipc: getting raw conn for peer creds: %w", err)
	}

	var ucred *unix.Ucred
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil {
		return PeerCred{}, fmt.Errorf("ipc: control for peer creds: %w", err)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("ipc: SO_PEERCRED: %w", sockErr)
	}

	return PeerCred{PID: int(ucred.Pid), UID: int(ucred.Uid), GID: int(ucred.Gid)}, nil
}
