package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/cgroup"
	"github.com/gateway/netjail/internal/dnsproxy"
	"github.com/gateway/netjail/internal/firewall"
	"github.com/gateway/netjail/internal/ipc"
	"github.com/gateway/netjail/internal/logevent"
	"github.com/gateway/netjail/internal/policy"
	"github.com/gateway/netjail/internal/registry"
)

// DefaultUpstreamDNS is the resolver each run's DNS proxy forwards queries to.
const DefaultUpstreamDNS = "1.1.1.1:53"

// DefaultNFLOGGroup is the nftables NFLOG group every run's firewall rules log to,
// and the single group the daemon's connection logger listens on.
const DefaultNFLOGGroup = 0

// logDir is the shared, user-readable directory the daemon writes per-run JSONL logs
// to (the daemon is root; the invoking user must be able to read these for `observe`).
const logDir = "/run/netjail/logs"

// connDrainGrace is how long teardown waits after a run's cgroup empties before
// closing its log sink, so asynchronous NFLOG events can finish draining (FR-012).
const connDrainGrace = 500 * time.Millisecond

// unwinder collects rollback steps and runs them in reverse (LIFO) order, so a setup
// failure unwinds exactly the resources already created, most-recent-first.
type unwinder struct {
	steps []func()
}

func (u *unwinder) add(step func()) {
	u.steps = append(u.steps, step)
}

func (u *unwinder) unwind() {
	for i := len(u.steps) - 1; i >= 0; i-- {
		u.steps[i]()
	}
}

// Preflight verifies the host is fit to run netjaild (FR-016): root, a cgroup v2
// unified hierarchy, and the nft binary on PATH. It returns the detected cgroup mount
// for reuse by New, or an actionable error naming the missing prerequisite.
func Preflight() (*cgroup.Mount, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("daemon: netjaild must run as root (uid 0) to create cgroups and program nftables; run it via packaging/netjaild.service or with sudo")
	}
	mount, err := cgroup.DetectMount("")
	if err != nil {
		return nil, fmt.Errorf("daemon: cgroup v2 preflight failed: %w", err)
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("daemon: nft binary not found on PATH; install nftables (e.g. `apt install nftables`): %w", err)
	}
	return mount, nil
}

// runState is everything the daemon tracks for one active run, needed to tear it down
// and to demux NFLOG/log lookups for it.
type runState struct {
	runID  string
	group  *cgroup.Group
	fw     *firewall.Handle
	proxy  *dnsproxy.Proxy
	sink   api.EventSink
	logf   *os.File
	cancel context.CancelFunc
}

// Daemon orchestrates every run's lifecycle: registry bookkeeping, cgroup + firewall +
// DNS proxy setup, connection-log demuxing, and teardown when a run's cgroup empties.
type Daemon struct {
	mount       *cgroup.Mount
	reg         *registry.Registry
	upstreamDNS string
	nflogGroup  uint16

	seq uint64 // atomic; feeds deriveRunID

	mu   sync.Mutex
	runs map[string]*runState

	ctx    context.Context
	cancel context.CancelFunc
}

// New builds a Daemon. mount is the cgroup v2 mount from Preflight; reg is the
// process registry (already loaded via registry.New); upstreamDNS is the resolver
// each run's DNS proxy forwards to (DefaultUpstreamDNS if empty); nflogGroup is the
// shared NFLOG group number every run's firewall rules log to.
func New(mount *cgroup.Mount, reg *registry.Registry, upstreamDNS string, nflogGroup uint16) *Daemon {
	if upstreamDNS == "" {
		upstreamDNS = DefaultUpstreamDNS
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Daemon{
		mount:       mount,
		reg:         reg,
		upstreamDNS: upstreamDNS,
		nflogGroup:  nflogGroup,
		runs:        make(map[string]*runState),
		ctx:         ctx,
		cancel:      cancel,
	}
}

// StartConnLogger opens the shared NFLOG listener that turns firewall accept/drop
// records into api.ConnEvent entries on each run's sink (FR-012a). Returns a close
// func for the caller to invoke on shutdown.
func (d *Daemon) StartConnLogger() (func() error, error) {
	cl := newConnLogger(d.nflogGroup, d)
	return cl.start(d.ctx)
}

// Reconcile recovers from a prior daemon crash. Runs whose process is already gone are
// torn down immediately (leftover nft table + cgroup). Runs whose process is still
// alive are re-adopted: a fresh teardown watcher is attached so their state is cleaned
// up when they eventually exit (otherwise they would leak forever, since the original
// WaitEmpty goroutine died with the old daemon).
func (d *Daemon) Reconcile() {
	for _, runID := range d.reg.Reconcile() { // returns runIDs whose PID is dead
		d.cleanupOrphan(runID)
	}
	for _, tp := range d.reg.List() { // whatever remains is still alive
		d.readopt(tp.RunID)
	}
}

// cleanupOrphan tears down the leftover nft table and cgroup for a dead run. It uses
// firewall.TeardownByRunID so the table-name sanitization lives in exactly one place
// (a hyphen in the runID becomes an underscore in the table name).
func (d *Daemon) cleanupOrphan(runID string) {
	if err := firewall.TeardownByRunID(runID); err != nil {
		fmt.Fprintf(os.Stderr, "daemon: reconcile: tearing down leftover nft state for %s: %v\n", runID, err)
	}
	if g, err := d.mount.Open(runID); err == nil {
		g.Remove()
	}
}

// readopt attaches a teardown watcher to a still-live run inherited from a prior daemon,
// so its nft table + cgroup + registry entry are cleaned up when its process exits. Its
// existing nft rules keep enforcing in the meantime (they survived the daemon restart);
// the DNS proxy does not, so DNS-dependent new connections fail closed until re-run.
func (d *Daemon) readopt(runID string) {
	g, err := d.mount.Open(runID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon: reconcile: cannot re-adopt run %s: %v\n", runID, err)
		return
	}
	go func() {
		select {
		case <-g.WaitEmpty(d.ctx):
		case <-d.ctx.Done():
			return
		}
		d.cleanupOrphan(runID)
		if err := d.reg.Remove(runID); err != nil {
			fmt.Fprintf(os.Stderr, "daemon: reconcile: removing registry entry for %s: %v\n", runID, err)
		}
	}()
}


// Handler returns the ipc.Handler that dispatches Setup/PS requests.
func (d *Daemon) Handler() ipc.Handler {
	return func(cred ipc.PeerCred, typ api.MsgType, body []byte) (api.MsgType, any) {
		switch typ {
		case api.MsgSetup:
			var req api.SetupRequest
			if err := json.Unmarshal(body, &req); err != nil {
				return api.MsgError, api.SetupResponse{Err: fmt.Sprintf("decoding setup request: %v", err)}
			}
			resp := d.setup(cred, req)
			if resp.Err != "" {
				return api.MsgError, resp
			}
			return api.MsgSetupResp, resp
		case api.MsgPS:
			return api.MsgPSResp, api.PSResponse{Runs: d.reg.List()}
		default:
			return api.MsgError, api.SetupResponse{Err: fmt.Sprintf("daemon: unknown request type %d", typ)}
		}
	}
}

// setup performs the full FR-001a/002/005-008 sequence for one run: rules must be
// active before this returns, and any failure unwinds every resource already
// created, in reverse order, before replying with SetupResponse.Err set.
func (d *Daemon) setup(cred ipc.PeerCred, req api.SetupRequest) api.SetupResponse {
	pid := cred.PID // trust the kernel-verified peer PID only, never the request body (FR-002)
	runID := deriveRunID(pid, atomic.AddUint64(&d.seq, 1))

	var rollback unwinder
	fail := func(stage string, err error) api.SetupResponse {
		rollback.unwind()
		return api.SetupResponse{Err: fmt.Sprintf("daemon: setup failed at %s for run %s: %v", stage, runID, err)}
	}

	tracked := api.TrackedProc{
		PID:           pid,
		Binary:        req.Binary,
		PolicySource:  "cli",
		RunID:         runID,
		StartedAtUnix: time.Now().Unix(),
	}
	if err := d.reg.Add(tracked); err != nil {
		return fail("registry.Add", err)
	}
	rollback.add(func() { d.reg.Remove(runID) })

	group, err := d.mount.Create(runID)
	if err != nil {
		return fail("cgroup.Create", err)
	}
	rollback.add(func() { group.Remove() })

	if err := group.AddPID(pid); err != nil {
		return fail("cgroup.AddPID", err)
	}

	dnsPort, err := freeLoopbackPort()
	if err != nil {
		return fail("allocating dns proxy port", err)
	}
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)

	fw, err := firewall.Setup(runID, group.RelPath(), dnsAddr, req.Mode)
	if err != nil {
		return fail("firewall.Setup", err)
	}
	rollback.add(func() { fw.Teardown() })

	// The daemon runs as root, so logevent.DefaultLogPath would resolve to /root and be
	// unreadable to the invoking (unprivileged) user — `observe` must read this file.
	// Default to a shared, world-readable location keyed by runID; honor an explicit
	// --log (req.LogPath) when the caller supplied one.
	logPath := req.LogPath
	if logPath == "" {
		logPath = filepath.Join(logDir, runID+".jsonl")
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return fail("creating log directory", err)
	}
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fail("opening log file", err)
	}
	rollback.add(func() { logf.Close() })
	sink := logevent.MultiSink(logevent.NewJSONLSink(logf), logevent.NewTermSink(os.Stderr, true))

	proxy := dnsproxy.New(d.upstreamDNS, sink)
	matcher := policy.NewMatcher(req.Policy)
	proxy.Register(runID, matcher, fw)
	rollback.add(func() { proxy.Unregister(runID); proxy.Shutdown() })

	if err := startDNSProxy(proxy, dnsAddr); err != nil {
		return fail("starting dns proxy", err)
	}

	// Program literal IP and CIDR entries into the allow-set at setup (no DNS needed);
	// Domain/Wildcard entries are added later by the DNS proxy as they resolve.
	for _, entry := range req.Policy.Allow {
		if entry.Kind != api.EntryIP && entry.Kind != api.EntryCIDR {
			continue
		}
		if err := fw.Add(runID, entry.Raw, 0); err != nil {
			return fail("adding direct allow entry "+entry.Raw, err)
		}
	}

	runCtx, cancel := context.WithCancel(d.ctx)
	rs := &runState{runID: runID, group: group, fw: fw, proxy: proxy, sink: sink, logf: logf, cancel: cancel}
	d.mu.Lock()
	d.runs[runID] = rs
	d.mu.Unlock()

	go func() {
		<-group.WaitEmpty(runCtx)
		// NFLOG delivery is asynchronous: once the cgroup empties, let any in-flight
		// accept/block events for this run drain to the sink before teardown closes the
		// log file — otherwise short-lived connections lose their ConnEvents.
		select {
		case <-time.After(connDrainGrace):
		case <-d.ctx.Done():
		}
		d.teardownRun(runID)
	}()

	return api.SetupResponse{RunID: runID, CgroupID: group.RelPath(), LogPath: logPath}
}

// startDNSProxy starts the proxy's UDP and TCP listeners and reports whether either
// failed to bind within a short grace window. ListenAndServe blocks on success, so a
// short timeout is the only practical way to distinguish "bound fine, serving" from
// "failed immediately" without changing dnsproxy's blocking API.
func startDNSProxy(proxy *dnsproxy.Proxy, addr string) error {
	errCh := make(chan error, 2)
	go func() { errCh <- proxy.ListenUDP(addr) }()
	go func() { errCh <- proxy.ListenTCP(addr) }()

	select {
	case err := <-errCh:
		if err != nil {
			proxy.Shutdown()
			return err
		}
		return nil
	case <-time.After(150 * time.Millisecond):
		return nil
	}
}

// freeLoopbackPort picks a currently-unused loopback UDP port for a run's DNS proxy.
// There is an unavoidable small race between closing this probe socket and the proxy
// binding the same port (dnsproxy.ListenUDP owns its own listener, so a socket can't
// be handed off); acceptable for MVP-1 per the plan's "pick a per-run port" note.
func freeLoopbackPort() (int, error) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("daemon: allocating a free loopback port: %w", err)
	}
	defer conn.Close()
	addr := conn.LocalAddr().(*net.UDPAddr)
	return addr.Port, nil
}

// teardownRun releases every resource for runID (FR-015): firewall rules, DNS proxy
// registration, cgroup, registry entry, and the log file. Safe to call more than
// once; only the first call finds the runState and does anything.
func (d *Daemon) teardownRun(runID string) {
	d.mu.Lock()
	rs, ok := d.runs[runID]
	if ok {
		delete(d.runs, runID)
	}
	d.mu.Unlock()
	if !ok {
		return
	}

	rs.cancel()
	if err := rs.fw.Teardown(); err != nil {
		fmt.Fprintf(os.Stderr, "daemon: tearing down firewall for run %s: %v\n", runID, err)
	}
	rs.proxy.Unregister(runID)
	if err := rs.proxy.Shutdown(); err != nil {
		fmt.Fprintf(os.Stderr, "daemon: shutting down dns proxy for run %s: %v\n", runID, err)
	}
	if err := rs.group.Remove(); err != nil {
		fmt.Fprintf(os.Stderr, "daemon: removing cgroup for run %s: %v\n", runID, err)
	}
	if err := d.reg.Remove(runID); err != nil {
		fmt.Fprintf(os.Stderr, "daemon: removing registry entry for run %s: %v\n", runID, err)
	}
	rs.logf.Close()
}

// Shutdown tears down every active run's daemon-side resources (firewall, cgroup,
// registry, dns proxy) for a graceful stop. It does not touch the tracked processes
// themselves.
func (d *Daemon) Shutdown() {
	d.mu.Lock()
	ids := make([]string, 0, len(d.runs))
	for id := range d.runs {
		ids = append(ids, id)
	}
	d.mu.Unlock()

	for _, id := range ids {
		d.teardownRun(id)
	}
	d.cancel()
}

// sinkFor implements connLookup for the connection logger.
func (d *Daemon) sinkFor(runID string) api.EventSink {
	d.mu.Lock()
	defer d.mu.Unlock()
	rs, ok := d.runs[runID]
	if !ok {
		return nil
	}
	return rs.sink
}

// domainFor implements connLookup for the connection logger.
func (d *Daemon) domainFor(runID, ip string) string {
	d.mu.Lock()
	rs, ok := d.runs[runID]
	d.mu.Unlock()
	if !ok {
		return ""
	}
	return rs.proxy.LookupDomain(runID, ip)
}
