package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/gateway/netjail/internal/events"
	"github.com/gateway/netjail/internal/shellenv"
	"github.com/gateway/netjail/internal/ui"
)

// cmdLogs streams the proxy's decisions.
//
// Reading from the daemon's unix socket rather than tailing the JSONL file: a
// subscriber gets a backlog followed by every new event with no polling, and log
// rotation cannot make it silently miss anything.
func cmdLogs(args []string) int {
	var (
		verbose bool
		asJSON  bool
		follow  = true
	)
	for _, a := range args {
		switch a {
		case "--verbose", "-v":
			verbose = true
		case "--json":
			asJSON = true
		case "--no-follow":
			follow = false
		default:
			fmt.Fprintf(os.Stderr, "netjail logs: unknown flag %q\n", a)
			return 2
		}
	}
	if verbose && asJSON {
		fmt.Fprintln(os.Stderr, "netjail logs: --verbose and --json are mutually exclusive")
		return 2
	}

	dir, err := shellenv.RuntimeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "netjail logs:", err)
		return 1
	}

	conn, err := net.Dial("unix", events.SocketPath(dir))
	if err != nil {
		fmt.Fprintf(os.Stderr, "netjail logs: cannot reach the proxy: %v\n", err)
		fmt.Fprintln(os.Stderr, "         is it running? try: systemctl --user status netjail-proxy")
		return 1
	}
	defer conn.Close()

	// Ctrl-C is the normal way to leave a live tail, so it exits quietly rather
	// than printing a stack or an error.
	go func() {
		waitForInterrupt()
		conn.Close()
	}()

	out := ui.New(os.Stdout)
	color := out.Color()
	width := terminalWidth()

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)

	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}

		if asJSON {
			// Pass the daemon's bytes through unchanged: they are already the
			// sanitized record, and re-encoding could only lose fidelity.
			fmt.Println(string(line))
			continue
		}

		var e events.Event
		if err := json.Unmarshal(line, &e); err != nil {
			continue // a record we cannot read is not worth guessing at
		}
		if verbose {
			fmt.Println(e.Verbose(color))
		} else {
			fmt.Println(e.Display(color, width))
		}

		if !follow {
			// --no-follow shows the backlog and stops. The daemon does not mark
			// where history ends, so we drain what is buffered and leave once the
			// stream goes quiet.
			conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		}
	}

	if err := sc.Err(); err != nil && !isClosed(err) && follow {
		fmt.Fprintln(os.Stderr, "netjail logs:", err)
		return 1
	}
	return 0
}

func isClosed(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "use of closed") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "i/o timeout") ||
		err == io.EOF
}

// terminalWidth reports the usable width for truncation, or 0 when the output is
// not a terminal and lines should be left intact.
func terminalWidth() int {
	f, ok := any(os.Stdout).(*os.File)
	if !ok {
		return 0
	}
	var ws struct {
		rows, cols, xpix, ypix uint16
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(),
		uintptr(syscall.TIOCGWINSZ), uintptrOf(&ws))
	if errno != 0 || ws.cols == 0 {
		return 0
	}
	return int(ws.cols)
}
