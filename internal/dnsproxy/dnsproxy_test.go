package dnsproxy

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/gateway/netjail/internal/api"
)

// mockMatcher matches names in allowed (case-insensitive, trailing-dot tolerant).
type mockMatcher struct {
	allowed map[string]bool
}

func (m *mockMatcher) Matches(name string) bool {
	return m.allowed[strings.ToLower(strings.TrimSuffix(name, "."))]
}

type addCall struct {
	runID string
	ip    string
	ttl   int
}

type mockAllowSet struct {
	mu    sync.Mutex
	calls []addCall
}

func (a *mockAllowSet) Add(runID string, ip string, ttlSeconds int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, addCall{runID, ip, ttlSeconds})
	return nil
}

func (a *mockAllowSet) snapshot() []addCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]addCall, len(a.calls))
	copy(out, a.calls)
	return out
}

type mockSink struct {
	mu   sync.Mutex
	dns  []api.DNSEvent
	conn []api.ConnEvent
}

func (s *mockSink) Conn(e api.ConnEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conn = append(s.conn, e)
}

func (s *mockSink) DNS(e api.DNSEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dns = append(s.dns, e)
}

func (s *mockSink) snapshotDNS() []api.DNSEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.DNSEvent, len(s.dns))
	copy(out, s.dns)
	return out
}

// startStubUpstream runs an in-process DNS server that answers fixed A records for
// known names and NXDOMAIN otherwise. Returns its address and a shutdown func.
func startStubUpstream(t *testing.T, records map[string][]string, ttl uint32) (addr string, shutdown func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		if len(req.Question) == 0 {
			_ = w.WriteMsg(resp)
			return
		}
		q := req.Question[0]
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		ips, ok := records[name]
		if !ok {
			resp.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(resp)
			return
		}
		for _, ipStr := range ips {
			rr := &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.ParseIP(ipStr),
			}
			resp.Answer = append(resp.Answer, rr)
		}
		_ = w.WriteMsg(resp)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go srv.ActivateAndServe()
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func startProxy(t *testing.T, upstream string, sink api.EventSink) (p *Proxy, addr string) {
	t.Helper()
	p = New(upstream, sink)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	addr = pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(p.handle)}
	go srv.ActivateAndServe()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return p, addr
}

func query(t *testing.T, proxyAddr, name string) *dns.Msg {
	t.Helper()
	c := new(dns.Client)
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	resp, _, err := c.Exchange(m, proxyAddr)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	return resp
}

func TestMatchedNameGrantsAndLogs(t *testing.T) {
	upstream, stop := startStubUpstream(t, map[string][]string{
		"allowed.example.com":   {"1.2.3.4"},
		"unallowed.example.com": {"9.9.9.9"},
	}, 300)
	defer stop()

	sink := &mockSink{}
	proxy, addr := startProxy(t, upstream, sink)

	allow := &mockAllowSet{}
	matcher := &mockMatcher{allowed: map[string]bool{"allowed.example.com": true}}
	proxy.Register("run1", matcher, allow)

	resp := query(t, addr, "allowed.example.com")
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected success, got rcode %d", resp.Rcode)
	}

	resp2 := query(t, addr, "unallowed.example.com")
	if resp2.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected success, got rcode %d", resp2.Rcode)
	}

	waitFor(t, func() bool { return len(sink.snapshotDNS()) == 2 })

	calls := allow.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected exactly 1 Add call, got %d: %+v", len(calls), calls)
	}
	if calls[0].ip != "1.2.3.4" || calls[0].ttl != 300 || calls[0].runID != "run1" {
		t.Fatalf("unexpected Add call: %+v", calls[0])
	}

	if got := proxy.LookupDomain("run1", "1.2.3.4"); got != "allowed.example.com" {
		t.Fatalf("LookupDomain matched = %q, want allowed.example.com", got)
	}
	if got := proxy.LookupDomain("run1", "9.9.9.9"); got != "unallowed.example.com" {
		t.Fatalf("LookupDomain unmatched = %q, want unallowed.example.com (map populated regardless of match)", got)
	}

	events := sink.snapshotDNS()
	domains := map[string]bool{}
	for _, e := range events {
		domains[e.Domain] = true
		if e.RunID != "run1" {
			t.Fatalf("event RunID = %q, want run1", e.RunID)
		}
		if e.Err != "" {
			t.Fatalf("unexpected event error: %s", e.Err)
		}
	}
	if !domains["allowed.example.com"] || !domains["unallowed.example.com"] {
		t.Fatalf("missing expected domains in events: %+v", events)
	}
}

func TestUnmatchedNameNotAdded(t *testing.T) {
	upstream, stop := startStubUpstream(t, map[string][]string{
		"other.example.com": {"5.6.7.8"},
	}, 60)
	defer stop()

	sink := &mockSink{}
	proxy, addr := startProxy(t, upstream, sink)

	allow := &mockAllowSet{}
	matcher := &mockMatcher{allowed: map[string]bool{"only-this.example.com": true}}
	proxy.Register("run2", matcher, allow)

	query(t, addr, "other.example.com")
	waitFor(t, func() bool { return len(sink.snapshotDNS()) == 1 })

	if calls := allow.snapshot(); len(calls) != 0 {
		t.Fatalf("expected no Add calls for unmatched name, got %+v", calls)
	}
}

func TestUpstreamFailureReturnsServfailAndLogsErr(t *testing.T) {
	// Point "upstream" at a closed UDP port so the exchange fails outright.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadUpstream := pc.LocalAddr().String()
	_ = pc.Close() // nothing listens here now

	sink := &mockSink{}
	proxy, addr := startProxy(t, deadUpstream, sink)
	proxy.Register("run3", &mockMatcher{allowed: map[string]bool{}}, &mockAllowSet{})

	c := new(dns.Client)
	c.Timeout = 2 * time.Second
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("whatever.example.com"), dns.TypeA)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange with proxy failed: %v", err)
	}
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got rcode %d", resp.Rcode)
	}

	waitFor(t, func() bool { return len(sink.snapshotDNS()) == 1 })
	events := sink.snapshotDNS()
	if events[0].Err == "" {
		t.Fatalf("expected DNSEvent.Err to be set on upstream failure")
	}
}

func TestLookupDomainEmptyWhenUnknownOrUnregistered(t *testing.T) {
	sink := &mockSink{}
	proxy, _ := startProxy(t, "127.0.0.1:1", sink)

	if got := proxy.LookupDomain("nope", "1.1.1.1"); got != "" {
		t.Fatalf("expected empty domain with no run registered, got %q", got)
	}

	proxy.Register("run4", &mockMatcher{}, &mockAllowSet{})
	if got := proxy.LookupDomain("wrong-run", "1.1.1.1"); got != "" {
		t.Fatalf("expected empty domain for mismatched runID, got %q", got)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("condition not met within timeout")
	}
}
