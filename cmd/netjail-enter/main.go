// Command netjail-enter joins the containment network namespace, drops every
// privilege, and execs the requested command as the invoking user.
//
// This is the only binary in the system that carries a capability
// (cap_sys_admin+ep). CAP_SYS_ADMIN is close to root, so a bug here is a local
// privilege escalation. The whole design of this program is shaped by that:
//
//   - It takes no configuration. The namespace path is a compile-time constant,
//     not an argument, not an environment variable, not a file it parses. There is
//     no input an attacker can supply that changes which namespace it joins.
//   - It touches nothing from argv until after every privilege is gone. The only
//     thing read before the drop is the argument *count*.
//   - It carries a file capability rather than the setuid bit, so it never runs as
//     root and never has to shed a uid. The kernel marks it AT_SECURE, which makes
//     the dynamic loader ignore LD_PRELOAD and friends; the static build removes
//     even that consideration.
//
// If you change the namespace name in net.conf you must rebuild this binary with
// -ldflags "-X main.nsPath=/run/netns/<name>". That inconvenience is deliberate:
// making the path configurable at runtime would mean parsing a file while holding
// CAP_SYS_ADMIN, which is exactly what this program refuses to do.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/gateway/netjail/internal/netns"
)

// nsPath is the namespace this binary will join. Override at build time only.
var nsPath = "/run/netns/netjail"

// resolvConfPath is the namespace's resolver configuration, bind-mounted over
// /etc/resolv.conf for the sandboxed process. Compile-time, like nsPath.
var resolvConfPath = "/etc/netns/netjail/resolv.conf"

// systemCABundle is the distribution trust store, and the target of a bind mount
// that puts the sandbox CA into the path every TLS library looks at by default.
//
// Injecting trust through the environment alone turned out to be fragile: netjail sets
// SSL_CERT_FILE, and anything started later can set it again. On one machine
// something reset it to this very path, which does not contain the sandbox CA — so
// curl kept working from CURL_CA_BUNDLE while Python failed with
// CERTIFICATE_VERIFY_FAILED, for the same request through the same proxy.
//
// Replacing the file itself inside the private mount namespace makes the default
// answer correct, so clobbering the variable no longer matters. The host's store is
// untouched: the mount is private and cannot propagate.
var systemCABundle = "/etc/ssl/certs/ca-certificates.crt"

// caBundleRelPath is where netjail keeps the bundle it generates, relative to the
// invoking user's home directory.
const caBundleRelPath = ".config/netjail/ca/bundle.crt"

// hostSockets are unix sockets that would let a sandboxed process reach the
// Internet without going anywhere near the network namespace.
//
// A network namespace isolates the routing table. It does not isolate unix
// sockets, and /run is the same filesystem inside and out — so asking a host
// daemon to do the networking on your behalf sidesteps the whole design:
//
//	docker.sock   `docker run --net=host curl ...`   full escape
//	user bus      `systemd-run --user ...`           spawns in the host netns
//	resolved      glibc's nss-resolve                resolves through the host,
//	                                                 bypassing the DNS sinkhole
//
// Each is made unusable by bind-mounting /dev/null over it inside this process's
// private mount namespace: connect() then fails with ENOTSOCK. The host's own
// sockets are untouched — the mount is private, and nothing outside this process
// tree can observe it.
//
// The list is a compile-time constant with no way to override it at runtime. That
// is consistent with the rest of this binary, and it means a caller cannot ask for
// the protection to be dropped.
//
// Be clear about what this is: a deny-list, not a boundary. It closes the vectors
// that exist on an ordinary developer workstation. A host daemon that is not listed
// here, with a socket in a shared directory and the ability to make outbound
// connections, remains an escape. Only a mount namespace that hides /run entirely
// would be a boundary, and that is the filesystem isolation this tool exists to
// avoid.
//
// %d is the caller's real uid, taken from the kernel rather than from anything the
// caller supplied.
var hostSockets = []string{
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run/podman/podman.sock",
	"/run/user/%d/podman/podman.sock",
	"/run/user/%d/bus",
	"/run/dbus/system_bus_socket",
	"/run/systemd/resolve/io.systemd.Resolve",
	"/run/systemd/resolve/io.systemd.Resolve.Monitor",
	"/run/containerd/containerd.sock",
	"/run/snapd.socket",
	"/run/avahi-daemon/socket",
	"/var/run/libvirt/libvirt-sock",
}

// exitSetupFailed reports that netjail-enter could not do its own job — it could not
// join the namespace or could not shed its privileges — as distinct from the
// target command failing.
//
// The value is deliberately far away from the small exit codes that `netjail __probe`
// uses to report connection outcomes. They previously overlapped, which made a
// failure to enter the namespace indistinguishable from "the connection was
// refused", and that turned an unrun probe into a passing containment check.
const exitSetupFailed = 125

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: netjail-enter <command> [args...]")
		os.Exit(2)
	}

	// Point the process at the namespace's resolver before joining it. Failure here
	// is not fatal: glibc's NSS reaches the host resolver over a unix socket and
	// keeps working, so a warning beats refusing to launch.
	if err := privateResolvConf(); err != nil {
		fmt.Fprintf(os.Stderr, "netjail-enter: warning: %v\n", err)
		fmt.Fprintln(os.Stderr, "netjail-enter: warning: programs that speak DNS directly (Go, musl, dig) may not resolve")
	}

	// Make the sandbox CA the default answer, so a tool that reads the system trust
	// store — or one whose SSL_CERT_FILE was overwritten by something started after
	// netjail — still verifies intercepted TLS.
	if err := privateCABundle(); err != nil {
		fmt.Fprintf(os.Stderr, "netjail-enter: warning: %v\n", err)
		fmt.Fprintln(os.Stderr, "netjail-enter: warning: https interception may fail for tools that read the system trust store")
	}

	// Cut off the host daemons that would do networking on the caller's behalf.
	// Best-effort by design: a machine without docker has nothing to block, and
	// failing to launch over an absent socket would be absurd.
	blockHostSockets()

	// Join the namespace. This is the only operation that needs the capability,
	// and it happens before anything else.
	if err := netns.Enter(nsPath); err != nil {
		fmt.Fprintf(os.Stderr, "netjail-enter: %v\n", err)
		fmt.Fprintln(os.Stderr, "netjail-enter: is the sandbox up? try: sudo systemctl start netjail-net")
		os.Exit(exitSetupFailed)
	}

	// Shed every privilege before looking at a single byte of the caller's input.
	if err := dropPrivileges(); err != nil {
		fmt.Fprintf(os.Stderr, "netjail-enter: %v\n", err)
		os.Exit(exitSetupFailed)
	}

	// From here on this is an ordinary unprivileged process that happens to be in
	// a different network namespace.
	path, err := exec.LookPath(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "netjail-enter: %v\n", err)
		os.Exit(127)
	}

	// Exec rather than fork: the sandbox adds no process layer, so the tty, job
	// control, signal delivery and exit status all remain between the caller's
	// shell and the target.
	if err := syscall.Exec(path, os.Args[1:], os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "netjail-enter: exec %s: %v\n", path, err)
		os.Exit(126)
	}
}

// privateResolvConf gives this process its own view of /etc/resolv.conf.
//
// Why this is necessary: setns(CLONE_NEWNET) changes the network namespace and
// nothing else, so a sandboxed process keeps reading the host's
// /etc/resolv.conf. On a systemd-resolved machine that names 127.0.0.53, which
// inside the namespace is the namespace's own empty loopback — so Go's resolver,
// musl and dig get nothing at all. `ip netns exec` solves this with exactly the
// same bind mount; netjail does not use ip, so it has to do it itself.
//
// Why it is not filesystem isolation: one file is replaced. The working
// directory, $HOME, every binary, node_modules, an agent's own config
// directory and ~/.ssh are the live host filesystem, shared and writable,
// exactly as they were.
func privateResolvConf() error {
	if _, err := os.Stat(resolvConfPath); err != nil {
		return fmt.Errorf("no namespace resolv.conf at %s: %w", resolvConfPath, err)
	}

	if err := syscall.Unshare(syscall.CLONE_NEWNS); err != nil {
		return fmt.Errorf("unshare(CLONE_NEWNS): %w", err)
	}

	// Mandatory, and the dangerous part if omitted. systemd leaves / shared, so
	// without this the bind mount below propagates back into the host's mount
	// namespace and replaces the real /etc/resolv.conf for the whole machine.
	if err := syscall.Mount("none", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making / private: %w", err)
	}

	if err := syscall.Mount(resolvConfPath, "/etc/resolv.conf", "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind-mounting %s: %w", resolvConfPath, err)
	}
	return nil
}

// privateCABundle puts the sandbox CA into the default trust path for this process.
//
// The bundle location is derived from the caller's own uid via /etc/passwd, not from
// anything they passed in, so this binary still takes no input before it drops
// privileges. Best-effort: no CA yet simply means no interception to trust.
func privateCABundle() error {
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return fmt.Errorf("looking up uid %d: %w", os.Getuid(), err)
	}
	bundle := filepath.Join(u.HomeDir, caBundleRelPath)

	if _, err := os.Stat(bundle); err != nil {
		return fmt.Errorf("no CA bundle at %s: %w", bundle, err)
	}
	if _, err := os.Stat(systemCABundle); err != nil {
		return fmt.Errorf("no system trust store at %s: %w", systemCABundle, err)
	}
	if err := syscall.Mount(bundle, systemCABundle, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind-mounting %s over %s: %w", bundle, systemCABundle, err)
	}
	return nil
}

// blockHostSockets makes each entry in hostSockets unusable for this process and
// its children. It must run after privateResolvConf has created the mount
// namespace and made / private, and before privileges are dropped.
//
// Failures are silent on purpose. Every one of these paths is absent on some
// perfectly normal machine, and a missing socket is already the desired state.
func blockHostSockets() {
	uid := os.Getuid()
	for _, pattern := range hostSockets {
		path := pattern
		if strings.Contains(pattern, "%d") {
			path = fmt.Sprintf(pattern, uid)
		}

		// Only ever cover an actual socket. Bind-mounting over something else
		// would be a bug in this list, and doing it blindly could hide a file the
		// caller legitimately needs.
		st, err := os.Stat(path)
		if err != nil || st.Mode()&os.ModeSocket == 0 {
			continue
		}
		// /dev/null rather than an empty file: it always exists, needs no
		// temporary directory, and connect() on it fails cleanly with ENOTSOCK.
		_ = syscall.Mount("/dev/null", path, "", syscall.MS_BIND, "")
	}
}

// Linux capability and prctl constants. Spelled out rather than imported from
// golang.org/x/sys so this binary depends on nothing outside the standard library.
const (
	capabilityVersion3 = 0x20080522

	prSetNoNewPrivs    = 38
	prCapAmbient       = 47
	prCapAmbientClrAll = 4
)

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct {
	effective   uint32
	permitted   uint32
	inheritable uint32
}

// dropPrivileges removes CAP_SYS_ADMIN and everything else, irreversibly.
//
// The order matters. no_new_privs goes first so that even if a later step fails,
// no exec from this process can ever regain privilege through another setuid or
// capability-bearing binary. Then the ambient set is cleared so no capability is
// inherited across the exec, and finally the permitted, effective and inheritable
// sets are zeroed, which is the point of no return: a capability that is not in
// the permitted set cannot be recovered.
func dropPrivileges() error {
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}

	// Clearing the ambient set is best-effort: kernels before 4.3 have no ambient
	// set at all, and its absence means there is nothing to inherit anyway.
	syscall.Syscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClrAll, 0, 0, 0, 0)

	hdr := capHeader{version: capabilityVersion3, pid: 0}
	var data [2]capData // all zero: no effective, permitted or inheritable caps
	if _, _, errno := syscall.Syscall(
		syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])),
		0,
	); errno != 0 {
		return fmt.Errorf("capset: %w", errno)
	}

	// A file capability grants privilege without changing the uid, so there should
	// be nothing to shed here. Verifying it anyway costs nothing and turns a
	// mistaken setuid install into a refusal rather than a root shell.
	if os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return fmt.Errorf("refusing to continue: effective ids (%d/%d) differ from real ids (%d/%d); netjail-enter must not be setuid",
			os.Geteuid(), os.Getegid(), os.Getuid(), os.Getgid())
	}
	return nil
}
