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
	"syscall"
	"unsafe"

	"github.com/gateway/netjail/internal/netns"
)

// nsPath is the namespace this binary will join. Override at build time only.
var nsPath = "/run/netns/netjail"

// exitSetupFailed reports that netjail-enter could not do its own job — it could not
// join the namespace or could not shed its privileges — as distinct from the
// target command failing.
//
// The value is deliberately far away from the small exit codes that `cs __probe`
// uses to report connection outcomes. They previously overlapped, which made a
// failure to enter the namespace indistinguishable from "the connection was
// refused", and that turned an unrun probe into a passing containment check.
const exitSetupFailed = 125

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: netjail-enter <command> [args...]")
		os.Exit(2)
	}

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
