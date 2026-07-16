// Package dnsproxy resolves DNS queries for a netjail run, logs them, and grants
// resolved IPs into the run's firewall allow-set when the queried name matches the
// run's policy.
//
// Run attribution: the daemon runs one Proxy listener per run, on a distinct loopback
// port that the firewall's per-cgroup nftables rule redirects that run's port-53
// traffic to. A query's run is therefore identified entirely by which listener
// received it — Register/Unregister bind a runID (plus its Matcher and AllowSet) to
// a *Proxy instance* rather than to any per-packet field, since raw DNS queries carry
// no run identity. This keeps the wire protocol untouched and matches how Task 6
// (firewall) is expected to wire dnsProxyAddr per run.
package dnsproxy

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/gateway/netjail/internal/api"
)

// run holds the state a single registered run needs to handle queries.
type run struct {
	id      string
	matcher api.Matcher
	allow   api.AllowSet

	mu      sync.RWMutex
	ipToDom map[string]string // resolved IP -> domain that produced it
}

// Proxy is a DNS proxy serving exactly one run at a time. The daemon creates one
// Proxy per run (see package doc for why) and calls Register once that run's policy
// is known.
type Proxy struct {
	upstream string
	sink     api.EventSink

	mu  sync.RWMutex
	run *run

	udp *dns.Server
	tcp *dns.Server
}

// New creates a Proxy that forwards queries to upstream (host:port) and emits
// api.DNSEvent records to sink.
func New(upstream string, sink api.EventSink) *Proxy {
	return &Proxy{upstream: upstream, sink: sink}
}

// Register binds runID's matcher and allow-set to this proxy. Call before traffic is
// redirected to the proxy's listen address.
func (p *Proxy) Register(runID string, matcher api.Matcher, allow api.AllowSet) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.run = &run{id: runID, matcher: matcher, allow: allow, ipToDom: make(map[string]string)}
}

// Unregister removes runID's state. Subsequent queries are answered with SERVFAIL
// until Register is called again.
func (p *Proxy) Unregister(runID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.run = nil
}

// currentRun returns the registered run, or nil if none is registered.
func (p *Proxy) currentRun() *run {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.run
}

// LookupDomain returns the domain that produced ip for runID, or "" if unknown, no
// run is registered, or runID does not match the run currently registered on this
// proxy (each Proxy serves exactly one run at a time; see package doc).
func (p *Proxy) LookupDomain(runID string, ip string) string {
	r := p.currentRun()
	if r == nil || r.id != runID {
		return ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.ipToDom[ip]
}

// ListenUDP starts a UDP listener on addr and serves until the Proxy is shut down or
// an unrecoverable error occurs. It blocks; call it in a goroutine.
func (p *Proxy) ListenUDP(addr string) error {
	srv := &dns.Server{Addr: addr, Net: "udp", Handler: dns.HandlerFunc(p.handle)}
	p.mu.Lock()
	p.udp = srv
	p.mu.Unlock()
	if err := srv.ListenAndServe(); err != nil {
		return fmt.Errorf("dnsproxy: udp listen %s: %w", addr, err)
	}
	return nil
}

// ListenTCP starts a TCP listener on addr and serves until the Proxy is shut down or
// an unrecoverable error occurs. It blocks; call it in a goroutine.
func (p *Proxy) ListenTCP(addr string) error {
	srv := &dns.Server{Addr: addr, Net: "tcp", Handler: dns.HandlerFunc(p.handle)}
	p.mu.Lock()
	p.tcp = srv
	p.mu.Unlock()
	if err := srv.ListenAndServe(); err != nil {
		return fmt.Errorf("dnsproxy: tcp listen %s: %w", addr, err)
	}
	return nil
}

// Shutdown gracefully stops any running listeners.
func (p *Proxy) Shutdown() error {
	p.mu.Lock()
	udp, tcp := p.udp, p.tcp
	p.mu.Unlock()
	var err error
	if udp != nil {
		if e := udp.Shutdown(); e != nil {
			err = e
		}
	}
	if tcp != nil {
		if e := tcp.Shutdown(); e != nil {
			err = e
		}
	}
	return err
}

// handle forwards a single query to upstream, logs a DNSEvent, and grants matched
// A-record IPs into the run's allow-set.
func (p *Proxy) handle(w dns.ResponseWriter, req *dns.Msg) {
	reply, upstreamErr := dns.Exchange(req, p.upstream)

	var qName string
	if len(req.Question) > 0 {
		qName = req.Question[0].Name
	}

	r := p.currentRun()
	var runID string
	if r != nil {
		runID = r.id
	}

	if upstreamErr != nil {
		p.emitEvent(runID, qName, nil, upstreamErr.Error())
		servfail := new(dns.Msg)
		servfail.SetRcode(req, dns.RcodeServerFailure)
		_ = w.WriteMsg(servfail)
		return
	}

	ips := p.processAnswers(r, reply)
	p.emitEvent(runID, qName, ips, "")
	_ = w.WriteMsg(reply)
}

// processAnswers walks the A records in reply, granting the resolved IP into the
// run's allow-set when the owner name matches the run's policy, and updating the
// run's IP->domain map. It returns every resolved A-record IP for the DNS event log,
// matched or not.
func (p *Proxy) processAnswers(r *run, reply *dns.Msg) []string {
	var ips []string
	for _, rr := range reply.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		ip := a.A.String()
		ips = append(ips, ip)

		if r == nil {
			continue
		}
		name := a.Hdr.Name
		r.mu.Lock()
		r.ipToDom[ip] = strings.TrimSuffix(name, ".")
		r.mu.Unlock()

		if r.matcher != nil && r.matcher.Matches(name) {
			ttl := int(a.Hdr.Ttl)
			_ = r.allow.Add(r.id, ip, ttl)
		}
	}
	return ips
}

func (p *Proxy) emitEvent(runID, domain string, ips []string, errStr string) {
	if p.sink == nil {
		return
	}
	p.sink.DNS(api.DNSEvent{
		TimeUnixNano: nowNano(),
		Domain:       strings.TrimSuffix(domain, "."),
		IPs:          ips,
		Err:          errStr,
		RunID:        runID,
	})
}

func nowNano() int64 {
	return time.Now().UnixNano()
}
