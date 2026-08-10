// Package csproxy is the sole Internet egress for the sandbox.
//
// Two listeners converge on one decision function:
//
//	:8080  explicit forward proxy (CONNECT and absolute-form requests) and
//	       transparent HTTP (origin-form requests with a Host header)
//	:8443  transparent TLS, entered by the namespace's redirect rule
//
// The host decision happens as early as it possibly can. For an explicit CONNECT
// or a transparent TLS connection, the host is known before anything is dialled,
// so a denial means no upstream contact at all: no DNS lookup, no TCP handshake,
// no SNI sent anywhere. Only after the host is allowed is TLS terminated, and only
// then is the path evaluated — before the request is forwarded.
//
// Every error path closes the connection. There is no branch in this package that
// forwards traffic without a policy decision having allowed it, and a request that
// cannot be understood is treated as unsupported rather than passed through.
package csproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gateway/netjail/internal/csca"
	"github.com/gateway/netjail/internal/cspolicy"
	"github.com/gateway/netjail/internal/events"
	"github.com/gateway/netjail/internal/policystore"
	"github.com/gateway/netjail/internal/sniff"
)

// Timeouts. A sandboxed process must not be able to pin resources by opening
// connections and saying nothing, but a long-running streamed response (which is
// how the Anthropic API replies) must not be cut off either — hence a deadline on
// reading the request head and none on the body.
const (
	handshakeTimeout = 10 * time.Second
	requestTimeout   = 30 * time.Second
	upstreamTimeout  = 30 * time.Second
	maxHeaderBytes   = 64 << 10
)

// maxInFlight bounds concurrent connections so that a runaway process degrades
// into refusals rather than exhausting memory.
const maxInFlight = 256

// Proxy holds everything the listeners share.
type Proxy struct {
	Store *policystore.Store
	CA    *csca.CA
	Sink  *events.Sink

	// Logf reports proxy-level problems that are not per-request events.
	Logf func(format string, args ...any)

	// DialContext and UpstreamTLS override how origins are reached. They exist so
	// the proxy can be exercised end to end against a local test server; in
	// production both are nil, which means the standard dialer and full
	// verification against the system roots.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	UpstreamTLS *tls.Config

	transport *http.Transport
	dialer    *net.Dialer
	sem       chan struct{}
	once      sync.Once
}

func (p *Proxy) init() {
	p.once.Do(func() {
		p.dialer = &net.Dialer{Timeout: upstreamTimeout, KeepAlive: 30 * time.Second}
		dial := p.dialer.DialContext
		if p.DialContext != nil {
			dial = p.DialContext
		}
		// Upstream TLS is fully verified against the system roots. Intercepting the
		// client side must not weaken the connection the data actually travels over,
		// so this config is never relaxed outside tests.
		upstreamTLS := p.UpstreamTLS
		if upstreamTLS == nil {
			upstreamTLS = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		p.transport = &http.Transport{
			DialContext:           dial,
			TLSClientConfig:       upstreamTLS,
			TLSHandshakeTimeout:   upstreamTimeout,
			ResponseHeaderTimeout: upstreamTimeout,
			MaxIdleConnsPerHost:   8,
			ForceAttemptHTTP2:     true,
			// Never buffer a response: an AI coding agent streams, and a buffered proxy
			// would turn a token stream into one delayed blob.
			DisableCompression: false,
		}
		p.sem = make(chan struct{}, maxInFlight)
	})
}

func (p *Proxy) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// emit records a decision. Every close-without-forwarding path calls this, so a
// blocked request is never silent.
func (p *Proxy) emit(secure bool, host, path, method string, d cspolicy.Decision) {
	if p.Sink == nil {
		return
	}
	var ver string
	if pol := p.Store.Load(); pol != nil {
		ver = pol.Version
	}
	p.Sink.Emit(events.New(secure, host, path, method, d, ver))
}

// acquire takes an in-flight slot, reporting whether one was available.
func (p *Proxy) acquire() bool {
	select {
	case p.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (p *Proxy) release() { <-p.sem }

// Serve accepts connections until ln is closed, dispatching each to handler.
func (p *Proxy) Serve(ln net.Listener, handler func(net.Conn)) error {
	p.init()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		if !p.acquire() {
			p.logf("at capacity (%d in flight), refusing connection", maxInFlight)
			conn.Close()
			continue
		}
		go func() {
			defer p.release()
			defer conn.Close()
			// A panic on one connection must not take the proxy down. It still
			// fails closed — the connection dies — but loudly rather than by
			// killing every other request in flight.
			defer func() {
				if r := recover(); r != nil {
					p.logf("panic handling connection: %v", r)
				}
			}()
			handler(conn)
		}()
	}
}

// ---- :8080, HTTP and CONNECT ------------------------------------------------

// HandleHTTP serves one client connection on the HTTP port. It covers all three
// shapes a client can arrive in: CONNECT, absolute-form (explicit proxy), and
// origin-form (transparently redirected).
func (p *Proxy) HandleHTTP(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 8<<10)

	for {
		if err := conn.SetReadDeadline(time.Now().Add(requestTimeout)); err != nil {
			return
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			// A malformed or absent request is not something to guess about.
			if !errors.Is(err, io.EOF) {
				p.emit(false, hostOfConn(conn), "/", "", cspolicy.Decision{Reason: cspolicy.ReasonUnsupportedProtocol})
			}
			return
		}
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			return
		}

		if req.Method == http.MethodConnect {
			// CONNECT owns the rest of the connection either way.
			p.handleConnect(conn, req)
			return
		}
		if keepAlive := p.handlePlain(conn, br, req); !keepAlive {
			return
		}
	}
}

// handleConnect implements the explicit-proxy tunnel. The host check happens
// before the 200 is sent and before anything upstream is touched.
func (p *Proxy) handleConnect(conn net.Conn, req *http.Request) {
	hostport := normalizeHostPort(req.URL.Host, "443")
	host, _, _ := net.SplitHostPort(hostport)

	pol := p.Store.Load()
	d := pol.CheckHost(hostport)
	if !d.Allow {
		p.emit(true, host, "/", req.Method, d)
		writeStatus(conn, http.StatusForbidden, d.Reason)
		return
	}

	// Only now is the client told the tunnel exists.
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	if d.Tunnel {
		p.emit(true, host, "/", "CONNECT", d)
		p.splice(conn, hostport, nil)
		return
	}
	p.intercept(conn, host, hostport, nil)
}

// handlePlain serves a non-CONNECT request: either absolute-form from an explicit
// proxy client, or origin-form from a transparently redirected one. It reports
// whether the connection may be reused.
func (p *Proxy) handlePlain(conn net.Conn, br *bufio.Reader, req *http.Request) bool {
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if host == "" {
		// Without a Host header there is no way to know where this was going, and
		// guessing from the socket's destination would be guessing.
		p.emit(false, hostOfConn(conn), "/", req.Method, cspolicy.Decision{Reason: cspolicy.ReasonUnsupportedProtocol})
		writeStatus(conn, http.StatusBadRequest, cspolicy.ReasonUnsupportedProtocol)
		return false
	}

	hostport := normalizeHostPort(host, "80")
	bareHost, _, _ := net.SplitHostPort(hostport)

	pol := p.Store.Load()
	if d := pol.CheckHost(hostport); !d.Allow {
		p.emit(false, bareHost, safePath(req), req.Method, d)
		writeStatus(conn, http.StatusForbidden, d.Reason)
		return false
	}
	return p.forward(conn, br, req, bareHost, "http", false)
}

// ---- :8443, transparent TLS -------------------------------------------------

// HandleTLS serves a connection that the namespace redirected from port 443.
//
// The SNI is read without consuming it, so the ClientHello can be replayed to
// whichever path is chosen. No SNI means we cannot know the destination — raw TLS
// to an IP literal, or something that is not TLS at all — and that is refused
// rather than forwarded blind.
func (p *Proxy) HandleTLS(conn net.Conn) {
	sni, replay, err := peekSNI(conn, handshakeTimeout)
	if err != nil || sni == "" {
		p.emit(true, hostOfConn(conn), "/", "", cspolicy.Decision{Reason: cspolicy.ReasonUnsupportedProtocol})
		return
	}

	hostport := net.JoinHostPort(sni, "443")
	pol := p.Store.Load()
	d := pol.CheckHost(hostport)
	if !d.Allow {
		// Nothing upstream has been contacted: no DNS, no handshake, no SNI leak.
		p.emit(true, sni, "/", "", d)
		return
	}
	if d.Tunnel {
		p.emit(true, sni, "/", "TUNNEL", d)
		p.splice(conn, hostport, replay)
		return
	}
	p.intercept(conn, sni, hostport, replay)
}

// intercept terminates TLS with a certificate minted for host, then serves the
// requests inside it. This is where path rules become possible.
func (p *Proxy) intercept(conn net.Conn, host, hostport string, replay []byte) {
	if p.CA == nil {
		// No CA means no interception. Refusing is the only correct answer:
		// tunnelling instead would silently drop path filtering, and the operator
		// would believe rules were being enforced that were not.
		p.emit(true, host, "/", "", cspolicy.Decision{Reason: cspolicy.ReasonProxyError})
		p.logf("no CA available, refusing to intercept %s (run: netjail setup-ca)", host)
		return
	}

	leaf, err := p.CA.LeafFor(host)
	if err != nil {
		p.emit(true, host, "/", "", cspolicy.Decision{Reason: cspolicy.ReasonProxyError})
		p.logf("minting certificate for %s: %v", host, err)
		return
	}

	client := conn
	if replay != nil {
		client = &replayConn{Conn: conn, r: io.MultiReader(bytes.NewReader(replay), conn)}
	}

	tc := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		// Offer only HTTP/1.1 to the client. Upstream may still be HTTP/2 — the
		// transport negotiates that independently — but keeping the client side to
		// one protocol keeps request parsing to one code path.
		NextProtos: []string{"http/1.1"},
	})

	if err := tc.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}
	if err := tc.Handshake(); err != nil {
		// Commonly a pinned client refusing our certificate. That is fail-closed,
		// and the fix is a no_intercept entry, so say which host it was.
		p.logf("TLS handshake with client for %s failed (pinned client? add it to no_intercept): %v", host, err)
		p.emit(true, host, "/", "", cspolicy.Decision{Reason: cspolicy.ReasonProxyError})
		return
	}
	if err := tc.SetDeadline(time.Time{}); err != nil {
		return
	}

	br := bufio.NewReaderSize(tc, 8<<10)
	for {
		if err := tc.SetReadDeadline(time.Now().Add(requestTimeout)); err != nil {
			return
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if err := tc.SetReadDeadline(time.Time{}); err != nil {
			return
		}
		if !p.forward(tc, br, req, host, "https", true) {
			return
		}
	}
}

// ---- forwarding -------------------------------------------------------------

// forward evaluates the path rule and, if allowed, relays the request upstream.
// It reports whether the connection may carry another request.
func (p *Proxy) forward(client net.Conn, br *bufio.Reader, req *http.Request, host, scheme string, secure bool) bool {
	// One snapshot for this request. Taking it once means the host check and the
	// path check can never disagree because a reload landed between them.
	pol := p.Store.Load()

	target := req.URL.RequestURI()
	d := pol.CheckPath(host, target)
	path, _ := cspolicy.NormalizePath(target)
	p.emit(secure, host, path, req.Method, d)

	if !d.Allow {
		// The body is never relayed. A blocked telemetry POST does not reach the
		// origin even in part.
		writeStatus(client, http.StatusForbidden, d.Reason)
		return false
	}

	// A protocol upgrade (WebSocket) stops being HTTP after the 101, so it is
	// relayed as bytes. The handshake URL was filtered above; frame contents are
	// not inspected, which is documented behaviour.
	if req.Header.Get("Upgrade") != "" {
		p.upgrade(client, req, host, scheme)
		return false
	}

	if err := p.roundTrip(client, req, host, scheme); err != nil {
		p.logf("forwarding %s %s%s: %v", req.Method, host, path, err)
		return false
	}
	return !req.Close
}

func (p *Proxy) roundTrip(client net.Conn, req *http.Request, host, scheme string) error {
	outURL := *req.URL
	outURL.Scheme = scheme
	outURL.Host = host

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	out := req.Clone(ctx)
	out.URL = &outURL
	out.Host = host
	out.RequestURI = ""
	out.Close = false
	stripHopByHop(out.Header)

	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		writeStatus(client, http.StatusBadGateway, cspolicy.ReasonProxyError)
		return err
	}
	defer resp.Body.Close()

	var head bytes.Buffer
	fmt.Fprintf(&head, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	respHeader := resp.Header.Clone()
	stripHopByHop(respHeader)
	// Length framing is ours to decide, not the origin's: we re-frame with
	// chunked or explicit length depending on what the transport gives us.
	respHeader.Del("Content-Length")
	if err := respHeader.Write(&head); err != nil {
		return err
	}

	chunked := resp.ContentLength < 0
	if chunked {
		head.WriteString("Transfer-Encoding: chunked\r\n")
	} else {
		fmt.Fprintf(&head, "Content-Length: %d\r\n", resp.ContentLength)
	}
	head.WriteString("\r\n")

	if _, err := client.Write(head.Bytes()); err != nil {
		return err
	}

	// Unbuffered copy. Every chunk the origin produces is written straight through,
	// which is what makes a streamed response arrive token by token.
	var w io.Writer = client
	if chunked {
		cw := httpChunkWriter{w: client}
		if _, err := io.Copy(cw, resp.Body); err != nil {
			return err
		}
		return cw.finish()
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

// upgrade relays a protocol upgrade as raw bytes after replaying the handshake.
func (p *Proxy) upgrade(client net.Conn, req *http.Request, host, scheme string) {
	hostport := normalizeHostPort(host, defaultPort(scheme))

	up, err := p.dialUpstream(hostport, scheme, host)
	if err != nil {
		writeStatus(client, http.StatusBadGateway, cspolicy.ReasonProxyError)
		p.logf("dialling %s for upgrade: %v", hostport, err)
		return
	}
	defer up.Close()

	out := req.Clone(context.Background())
	out.URL.Scheme = ""
	out.URL.Host = ""
	if err := out.Write(up); err != nil {
		return
	}
	spliceBoth(client, up)
}

// splice relays a connection upstream without inspecting it, for no_intercept
// hosts. replay carries any bytes already read from the client.
func (p *Proxy) splice(client net.Conn, hostport string, replay []byte) {
	up, err := p.dial(hostport)
	if err != nil {
		p.logf("dialling %s: %v", hostport, err)
		return
	}
	defer up.Close()

	if len(replay) > 0 {
		if _, err := up.Write(replay); err != nil {
			return
		}
	}
	spliceBoth(client, up)
}

// dialUpstream opens a connection to the origin, adding TLS for https.
func (p *Proxy) dialUpstream(hostport, scheme, serverName string) (net.Conn, error) {
	conn, err := p.dial(hostport)
	if err != nil {
		return nil, err
	}
	if scheme != "https" {
		return conn, nil
	}
	cfg := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	if p.UpstreamTLS != nil {
		cfg = p.UpstreamTLS.Clone()
		cfg.ServerName = serverName
	}
	tc := tls.Client(conn, cfg)
	if err := tc.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

// dial reaches an origin, honouring the DialContext override when set.
func (p *Proxy) dial(hostport string) (net.Conn, error) {
	if p.DialContext != nil {
		return p.DialContext(context.Background(), "tcp", hostport)
	}
	return p.dialer.Dial("tcp", hostport)
}

// spliceBoth copies in both directions until either side finishes.
func spliceBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	// Unblock the other direction by closing; both conns are closed by the caller.
	a.SetDeadline(time.Now())
	b.SetDeadline(time.Now())
	<-done
}

// ---- helpers ----------------------------------------------------------------

// hopByHop headers are connection-scoped and must not be relayed.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding",
}

func stripHopByHop(h http.Header) {
	for _, k := range hopByHop {
		h.Del(k)
	}
}

// writeStatus sends a minimal response carrying the decision reason.
//
// The reason is echoed to the client on purpose: a developer staring at a 403 from
// their own sandbox should be told it was host_not_whitelisted rather than left to
// guess, and it is the same string that appears in `netjail logs`.
func writeStatus(w io.Writer, code int, reason cspolicy.Reason) {
	body := fmt.Sprintf("netjail: %s\n", reason)
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\n"+
		"Content-Length: %d\r\n"+
		"X-Netjail-Reason: %s\r\n"+
		"Connection: close\r\n"+
		"\r\n%s", code, http.StatusText(code), len(body), reason, body)
}

// normalizeHostPort adds a default port when the host carries none.
func normalizeHostPort(host, defPort string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, defPort)
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// safePath extracts a loggable path from a request without ever exposing a query.
func safePath(req *http.Request) string {
	if req.URL == nil {
		return "/"
	}
	p, ok := cspolicy.NormalizePath(req.URL.RequestURI())
	if !ok {
		return "/"
	}
	return p
}

// hostOfConn names the socket's local destination, used only when the real host is
// unknown so that an event still says something useful.
func hostOfConn(c net.Conn) string {
	if c == nil || c.LocalAddr() == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(c.LocalAddr().String())
	if err != nil {
		return "unknown"
	}
	return host
}

// replayConn prepends already-read bytes to a connection.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// peekSNI reads exactly one TLS record, extracts the SNI, and returns the bytes so
// they can be replayed.
//
// The record length in the header bounds the read, so a client cannot make the
// proxy buffer without limit by claiming a huge ClientHello.
func peekSNI(conn net.Conn, timeout time.Duration) (string, []byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", nil, err
	}
	defer conn.SetReadDeadline(time.Time{})

	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", nil, err
	}
	length := int(binary.BigEndian.Uint16(hdr[3:5]))
	// 0x16 is a handshake record; anything else on port 443 is not TLS.
	if hdr[0] != 0x16 || length == 0 || length > maxTLSRecord {
		return "", append([]byte{}, hdr...), sniff.ErrNotClientHello
	}

	buf := make([]byte, 5+length)
	copy(buf, hdr)
	if _, err := io.ReadFull(conn, buf[5:]); err != nil {
		return "", buf, err
	}

	sni, _, err := sniff.ParseClientHello(buf)
	return strings.ToLower(strings.TrimSuffix(sni, ".")), buf, err
}

// maxTLSRecord is the largest legal TLS record payload.
const maxTLSRecord = 16384

// httpChunkWriter frames writes as HTTP chunked transfer encoding.
type httpChunkWriter struct{ w io.Writer }

func (c httpChunkWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if _, err := fmt.Fprintf(c.w, "%x\r\n", len(b)); err != nil {
		return 0, err
	}
	n, err := c.w.Write(b)
	if err != nil {
		return n, err
	}
	_, err = io.WriteString(c.w, "\r\n")
	return n, err
}

func (c httpChunkWriter) finish() error {
	_, err := io.WriteString(c.w, "0\r\n\r\n")
	return err
}
