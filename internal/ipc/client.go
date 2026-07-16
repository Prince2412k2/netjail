package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"github.com/gateway/netjail/internal/api"
)

// ErrDaemonUnreachable means the daemon's socket is absent or refusing connections —
// netjaild is not running (or not yet up). Distinct from ErrPermissionDenied so the CLI
// can print the right actionable fix.
var ErrDaemonUnreachable = errors.New("ipc: netjaild is not reachable (is netjaild.service running?)")

// ErrPermissionDenied means the socket exists and the daemon is up, but the caller is
// not permitted to connect to it — typically not a member of the "netjail" group.
var ErrPermissionDenied = errors.New("ipc: permission denied connecting to netjaild (are you a member of the \"netjail\" group?)")

// Client is a connection to a netjaild IPC socket.
type Client struct {
	conn *net.UnixConn
}

// Dial connects to the netjail IPC socket at path.
func Dial(path string) (*Client, error) {
	addr, err := net.ResolveUnixAddr("unix", path)
	if err != nil {
		return nil, fmt.Errorf("ipc: resolving socket path %s: %w", path, err)
	}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return nil, classifyDialErr(path, err)
	}
	return &Client{conn: conn}, nil
}

// Close closes the underlying connection.
func (c *Client) Close() error { return c.conn.Close() }

// Setup sends a SetupRequest and returns the daemon's SetupResponse.
func (c *Client) Setup(req api.SetupRequest) (api.SetupResponse, error) {
	if err := Encode(c.conn, api.MsgSetup, req); err != nil {
		return api.SetupResponse{}, err
	}
	var resp api.SetupResponse
	typ, err := DecodeInto(c.conn, &resp)
	if err != nil {
		return api.SetupResponse{}, fmt.Errorf("ipc: reading setup response: %w", err)
	}
	if typ == api.MsgError {
		return api.SetupResponse{}, fmt.Errorf("ipc: daemon error: %s", resp.Err)
	}
	if typ != api.MsgSetupResp {
		return api.SetupResponse{}, fmt.Errorf("ipc: unexpected response type %d to setup request", typ)
	}
	return resp, nil
}

// PS sends a PSRequest and returns the daemon's PSResponse.
func (c *Client) PS() (api.PSResponse, error) {
	if err := Encode(c.conn, api.MsgPS, api.PSRequest{}); err != nil {
		return api.PSResponse{}, err
	}
	var resp api.PSResponse
	typ, err := DecodeInto(c.conn, &resp)
	if err != nil {
		return api.PSResponse{}, fmt.Errorf("ipc: reading ps response: %w", err)
	}
	if typ != api.MsgPSResp {
		return api.PSResponse{}, fmt.Errorf("ipc: unexpected response type %d to ps request", typ)
	}
	return resp, nil
}

// Ping is the CLI's preflight reachability check (FR-003): can this caller reach and use
// netjaild? It distinguishes a down daemon from a permission problem so the CLI can print
// the right fix, and never causes a target to be exec'd on failure.
func Ping(path string) error {
	client, err := Dial(path)
	if err != nil {
		return err
	}
	defer client.Close()

	if _, err := client.PS(); err != nil {
		return fmt.Errorf("ipc: pinging netjaild: %w", err)
	}
	return nil
}

// classifyDialErr turns a raw dial failure into ErrDaemonUnreachable or
// ErrPermissionDenied, per FR-003.
func classifyDialErr(path string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w (socket: %s)", ErrPermissionDenied, path)
	}
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%w (socket: %s): %w", ErrDaemonUnreachable, path, err)
	}
	// Fall back to unreachable for anything else dial-related (ENOTSOCK, timeouts,
	// etc.) rather than surfacing a raw, unclassified error to the CLI.
	return fmt.Errorf("%w (socket: %s): %w", ErrDaemonUnreachable, path, err)
}
