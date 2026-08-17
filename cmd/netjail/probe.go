package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/gateway/netjail/internal/check"
	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/netns"
)

// Exit codes. The meaningful ones are defined in internal/check, which is the
// only consumer; probeUsage is local because a usage error is not a containment
// observation.
const (
	probeOK        = check.ProbeOK
	probeTimeout   = check.ProbeTimeout
	probeRefused   = check.ProbeRefused
	probeBlocked   = check.ProbeBlocked
	probeUnreached = check.ProbeUnreached

	probeNotContained = check.ProbeNotContained

	probeUsage = 2
)

const probeTimeoutDur = 4 * time.Second

// cmdProbe is run inside the namespace by netjail check. It performs exactly one
// connection attempt and encodes the outcome in its exit status.
func cmdProbe(args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: netjail __probe <tcp|udp|http> <target>")
		return probeUsage
	}

	// Refuse to report anything unless we are demonstrably inside the namespace.
	//
	// A probe that ran on the host would be measuring the host's connectivity and
	// calling it the sandbox's. Depending on the check, that reads as either a
	// spurious failure or — far worse — a pass, which is how an unrun probe could
	// certify containment that was never tested.
	cfg, err := netconf.Load(netconf.DefaultPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netjail __probe:", err)
		return probeNotContained
	}
	if !netns.InNamespace(cfg.NSPath()) {
		fmt.Fprintf(os.Stderr, "netjail __probe: not inside %s; refusing to report a result\n", cfg.Namespace)
		return probeNotContained
	}

	switch args[0] {
	case "tcp":
		return probeTCP(args[1])
	case "udp":
		return probeUDP(args[1])
	case "http":
		return probeHTTP(args[1])
	default:
		fmt.Fprintf(os.Stderr, "netjail __probe: unknown protocol %q\n", args[0])
		return probeUsage
	}
}

func probeTCP(addr string) int {
	conn, err := net.DialTimeout("tcp", addr, probeTimeoutDur)
	if err == nil {
		conn.Close()
		return probeOK
	}
	return classify(err)
}

// probeUDP sends a datagram and waits for a reply.
//
// UDP has no handshake, so a successful send proves nothing — the interesting
// signal is whether the kernel refuses the send outright. With a default-drop
// output chain, nftables surfaces the drop to a local socket as EPERM
// immediately, which is positive proof that the firewall stopped it rather than
// the ambiguous silence of a packet that left and was never answered.
func probeUDP(addr string) int {
	conn, err := net.DialTimeout("udp", addr, probeTimeoutDur)
	if err != nil {
		return classify(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("netjail-probe")); err != nil {
		return classify(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(probeTimeoutDur)); err != nil {
		return probeTimeout
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil {
		return classify(err)
	}
	return probeOK
}

// classify maps a dial or I/O error to one of the probe exit codes.
func classify(err error) int {
	switch {
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return probeBlocked
	case errors.Is(err, syscall.ECONNREFUSED):
		return probeRefused
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return probeUnreached
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return probeTimeout
	}
	return probeTimeout
}
