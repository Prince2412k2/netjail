package api

// RunMode selects how a run's egress is treated.
type RunMode int

const (
	// ModeEnforce applies the policy: allow-set IPs egress, everything else drops.
	ModeEnforce RunMode = iota
	// ModeObserve keeps the allow-set empty (everything is logged then dropped),
	// used by `netjail observe` to discover destinations without leaking traffic.
	ModeObserve
)

// MsgType tags each framed IPC message so the peer knows how to decode the body.
type MsgType int

const (
	MsgSetup MsgType = iota
	MsgSetupResp
	MsgPS
	MsgPSResp
	MsgError
)

// SetupRequest is sent by the CLI to ask the daemon to place the CLI's own PID into a
// new cgroup and install the egress rules for Policy before the CLI execs the target.
// The daemon reads the caller's real PID from the socket peer credentials — it is NOT
// carried in this message, so a client cannot ask to sandbox a PID that is not its own.
type SetupRequest struct {
	Policy Policy
	Binary string // argv[0] of the target, recorded for the registry and logs
	Mode   RunMode
}

// SetupResponse is the daemon's reply to SetupRequest. A non-empty Err means setup
// failed and the CLI MUST NOT exec the target (fail closed).
type SetupResponse struct {
	RunID    string
	CgroupID string // for diagnostics / `netjail ps`
	Err      string
}

// PSRequest asks the daemon for the list of currently tracked runs.
type PSRequest struct{}

// PSResponse carries the tracked-run list for `netjail ps`.
type PSResponse struct {
	Runs []TrackedProc
}

// TrackedProc is one entry in the daemon's registry of launched processes.
type TrackedProc struct {
	PID           int
	Binary        string
	PolicySource  string // "flags", a profile name, or a policy file path
	RunID         string
	StartedAtUnix int64
}
