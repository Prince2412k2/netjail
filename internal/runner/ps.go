package runner

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/ipc"
)

// psClient is the slice of *ipc.Client that `ps` needs, defined here so tests can
// inject a fake without touching the ipc package.
type psClient interface {
	PS() (api.PSResponse, error)
}

// FormatPSTable writes an aligned PID/BINARY/POLICY/RUNID/STARTED table (SC-010). An
// empty run list still prints the header row, not an error.
func FormatPSTable(w io.Writer, resp api.PSResponse) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tBINARY\tPOLICY\tRUNID\tSTARTED")
	for _, r := range resp.Runs {
		started := time.Unix(r.StartedAtUnix, 0).Local().Format(time.RFC3339)
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", r.PID, r.Binary, r.PolicySource, r.RunID, started)
	}
	tw.Flush()
}

// PSWithClient implements `netjail ps` against any psClient (real or fake).
func PSWithClient(client psClient, stdout, stderr io.Writer) int {
	resp, err := client.PS()
	if err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 1
	}
	FormatPSTable(stdout, resp)
	return 0
}

// PSCmd implements `netjail ps` against the real daemon over the default/env socket.
func PSCmd(stdout, stderr io.Writer) int {
	client, err := ipc.Dial(SocketPath())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer client.Close()
	return PSWithClient(client, stdout, stderr)
}
