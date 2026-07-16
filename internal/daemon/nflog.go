package daemon

import (
	"context"
	"fmt"
	"strings"
	"time"

	nflog "github.com/florianl/go-nflog/v2"

	"github.com/gateway/netjail/internal/api"
)

// parseLogPrefix recovers the runID and action ("allow"/"block") that firewall.render
// embeds in its NFLOG log prefixes ("netjail_<runID> allow " / "netjail_<runID> block ").
// ok is false for any string that isn't one of netjail's own prefixes, so callers can
// safely ignore NFLOG traffic logged by unrelated rules on the same group.
func parseLogPrefix(prefix string) (runID, action string, ok bool) {
	const marker = "netjail_"
	if !strings.HasPrefix(prefix, marker) {
		return "", "", false
	}
	fields := strings.Fields(prefix[len(marker):])
	if len(fields) < 2 {
		return "", "", false
	}
	return fields[0], fields[len(fields)-1], true
}

// connLookup resolves the daemon state a connLogger needs to turn a raw NFLOG record
// into an api.ConnEvent: which sink to emit to, and the domain (if any) that a run's
// DNS proxy resolved to the packet's destination IP.
type connLookup interface {
	sinkFor(runID string) api.EventSink
	domainFor(runID, ip string) string
}

// connLogger is the daemon's single NFLOG listener: all runs share one nflog group and
// are demultiplexed by the runID embedded in each rule's log prefix (FR-012a).
type connLogger struct {
	group  uint16
	lookup connLookup
}

func newConnLogger(group uint16, lookup connLookup) *connLogger {
	return &connLogger{group: group, lookup: lookup}
}

// start opens the NFLOG group and registers the packet hook. It returns a close func
// the caller must invoke on shutdown. Requires CAP_NET_ADMIN (root).
func (c *connLogger) start(ctx context.Context) (func() error, error) {
	nf, err := nflog.Open(&nflog.Config{
		Group:    c.group,
		Copymode: nflog.CopyPacket,
		Bufsize:  0xffff,
		// Flush each log record promptly (QThresh=1) and cap queue time at 10*10ms=100ms,
		// so short-lived connections' accept/block records reach us before a run tears
		// down — without these the kernel batches records and fast connects lose events.
		QThresh: 1,
		Timeout: 10,
	})
	if err != nil {
		return nil, fmt.Errorf("daemon: opening NFLOG group %d (requires CAP_NET_ADMIN): %w", c.group, err)
	}

	errFn := func(e error) int { return 0 } // keep the hook alive across transient read errors
	hook := func(a nflog.Attribute) int {
		c.handle(a)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, hook, errFn); err != nil {
		nf.Close()
		return nil, fmt.Errorf("daemon: registering NFLOG hook on group %d: %w", c.group, err)
	}

	return nf.Close, nil
}

func (c *connLogger) handle(a nflog.Attribute) {
	if a.Prefix == nil || a.Payload == nil {
		return
	}
	runID, action, ok := parseLogPrefix(*a.Prefix)
	if !ok {
		return
	}
	ip, port, err := parsePacket(*a.Payload)
	if err != nil {
		return
	}
	sink := c.lookup.sinkFor(runID)
	if sink == nil {
		return
	}
	sink.Conn(api.ConnEvent{
		TimeUnixNano: time.Now().UnixNano(),
		Domain:       c.lookup.domainFor(runID, ip),
		IP:           ip,
		Port:         port,
		Action:       action,
		RunID:        runID,
	})
}
