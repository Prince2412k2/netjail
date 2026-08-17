package csproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gateway/netjail/internal/csca"
	"github.com/gateway/netjail/internal/cspolicy"
	"github.com/gateway/netjail/internal/events"
	"github.com/gateway/netjail/internal/policystore"
)

// The policy every test runs against. allowed.test is intercepted and has a path
// rule; pinned.test is tunnelled without interception.
const testPolicy = `{
  "whitelist": ["allowed.test:443", "allowed.test:80", "pinned.test:443"],
  "no_intercept": ["pinned.test:443"],
  "blocked_paths": [{"host": "allowed.test", "path_prefix": "/api/event_logging"}]
}`

// harness is a running proxy wired to a local origin, so requests can be driven
// end to end without a namespace or root.
type harness struct {
	proxy   *Proxy
	httpLn  net.Listener
	tlsLn   net.Listener
	sink    *events.Sink
	origin  *originServer
	runtime string
}

// originServer stands in for every upstream host. It serves both plaintext and
// TLS, and records what it was actually asked for — which is how a test proves a
// blocked request never reached it.
type originServer struct {
	plainLn net.Listener
	tlsLn   net.Listener
	caPool  *x509.CertPool

	mu   sync.Mutex
	seen []string
}

func (o *originServer) record(path string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, path)
}

func (o *originServer) requests() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string{}, o.seen...)
}

func (o *originServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.record(r.URL.Path)
		switch r.URL.Path {
		case "/stream":
			// Emit in pieces with a gap, so a buffering proxy is detectable.
			fl, _ := w.(http.Flusher)
			for i := 0; i < 3; i++ {
				fmt.Fprintf(w, "chunk%d\n", i)
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(30 * time.Millisecond)
			}
		default:
			w.Header().Set("X-Origin", "yes")
			fmt.Fprintf(w, "origin:%s", r.URL.Path)
		}
	})
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	runtime := t.TempDir()
	sink, err := events.NewSink(runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })

	caDir := filepath.Join(t.TempDir(), "ca")
	if err := csca.Generate(caDir); err != nil {
		t.Fatal(err)
	}
	ca, err := csca.Load(caDir)
	if err != nil {
		t.Fatal(err)
	}

	origin := newOrigin(t)

	policyPath := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyPath, []byte(testPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &policystore.Store{}
	if err := store.Reload(policyPath); err != nil {
		t.Fatal(err)
	}

	p := &Proxy{
		Store: store,
		CA:    ca,
		Sink:  sink,
		Logf:  func(format string, args ...any) { t.Logf("proxy: "+format, args...) },
		// Every origin resolves to the local test server, so tests can use real
		// hostnames in the policy and in SNI.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			target := origin.plainLn.Addr().String()
			if port == "443" {
				target = origin.tlsLn.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		},
		UpstreamTLS: &tls.Config{RootCAs: origin.caPool, MinVersion: tls.VersionTLS12},
	}

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { httpLn.Close(); tlsLn.Close() })

	go p.Serve(httpLn, p.HandleHTTP)
	go p.Serve(tlsLn, p.HandleTLS)

	return &harness{proxy: p, httpLn: httpLn, tlsLn: tlsLn, sink: sink, origin: origin, runtime: runtime}
}

// clientCAs returns a pool trusting the proxy's own CA, which is what a sandboxed
// process gets through SSL_CERT_FILE.
func (h *harness) clientCAs(t *testing.T) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	caPEM, err := os.ReadFile(filepath.Join(h.proxy.CA.Dir(), csca.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("could not add the sandbox CA to a pool")
	}
	return pool
}

// ---- explicit proxy, plain HTTP ---------------------------------------------

func (h *harness) explicitClient(t *testing.T) *http.Client {
	t.Helper()
	proxyURL := "http://" + h.httpLn.Addr().String()
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(proxyURL) },
			TLSClientConfig: &tls.Config{
				RootCAs:    h.clientCAs(t),
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func TestExplicitHTTPAllowedHostIsForwarded(t *testing.T) {
	h := newHarness(t)
	resp, err := h.explicitClient(t).Get("http://allowed.test/hello")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "origin:/hello" {
		t.Fatalf("got %d %q, want 200 origin:/hello", resp.StatusCode, body)
	}
}

func TestExplicitHTTPDeniedHostIsBlocked(t *testing.T) {
	h := newHarness(t)
	resp, err := h.explicitClient(t).Get("http://evil.test/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Netjail-Reason"); got != string(cspolicy.ReasonHostNotWhitelisted) {
		t.Errorf("reason header = %q, want host_not_whitelisted", got)
	}
	// The decisive assertion: nothing was sent upstream at all.
	if reqs := h.origin.requests(); len(reqs) != 0 {
		t.Errorf("origin saw %v; a denied host must never be contacted", reqs)
	}
}

// ---- CONNECT and interception -----------------------------------------------

func TestConnectDeniedHostNeverReachesUpstream(t *testing.T) {
	h := newHarness(t)
	_, err := h.explicitClient(t).Get("https://evil.test/x")
	if err == nil {
		t.Fatal("expected the CONNECT to be refused")
	}
	if reqs := h.origin.requests(); len(reqs) != 0 {
		t.Errorf("origin saw %v after a denied CONNECT", reqs)
	}
}

// The headline capability: TLS is intercepted, so a path rule can fire on an
// otherwise-allowed host.
func TestInterceptedHTTPSAppliesPathRules(t *testing.T) {
	h := newHarness(t)
	client := h.explicitClient(t)

	resp, err := client.Get("https://allowed.test/v1/messages")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "origin:/v1/messages" {
		t.Fatalf("allowed path: got %d %q", resp.StatusCode, body)
	}

	resp, err = client.Post("https://allowed.test/api/event_logging/v2/batch", "application/json", strings.NewReader(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked path: status = %d, want 403", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Netjail-Reason"); got != string(cspolicy.ReasonBlockedPath) {
		t.Errorf("reason = %q, want blocked_path", got)
	}

	// The blocked request must not have reached the origin, body included.
	for _, p := range h.origin.requests() {
		if strings.HasPrefix(p, "/api/event_logging") {
			t.Errorf("origin received a blocked path %q", p)
		}
	}
}

// ---- transparent TLS --------------------------------------------------------

// A client that ignores the proxy environment is caught by the namespace redirect,
// which lands here. Host filtering must work from SNI alone.
func TestTransparentTLSFiltersBySNI(t *testing.T) {
	h := newHarness(t)

	get := func(sni, path string) (*http.Response, error) {
		conn, err := net.Dial("tcp", h.tlsLn.Addr().String())
		if err != nil {
			return nil, err
		}
		tc := tls.Client(conn, &tls.Config{
			ServerName: sni,
			RootCAs:    h.clientCAs(t),
			MinVersion: tls.VersionTLS12,
		})
		if err := tc.Handshake(); err != nil {
			conn.Close()
			return nil, err
		}
		req, _ := http.NewRequest("GET", "https://"+sni+path, nil)
		if err := req.Write(tc); err != nil {
			conn.Close()
			return nil, err
		}
		return http.ReadResponse(bufio.NewReader(tc), req)
	}

	resp, err := get("allowed.test", "/ok")
	if err != nil {
		t.Fatalf("allowed SNI: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "origin:/ok" {
		t.Fatalf("allowed SNI: got %d %q", resp.StatusCode, body)
	}

	// A denied SNI is dropped before any handshake completes, so the client sees a
	// closed connection rather than a response.
	if _, err := get("evil.test", "/x"); err == nil {
		t.Error("a denied SNI must not produce a usable connection")
	}
	for _, p := range h.origin.requests() {
		if p == "/x" {
			t.Error("origin was contacted for a denied SNI")
		}
	}
}

// TLS without SNI gives no way to know the destination, so it must fail closed
// rather than be forwarded blind.
func TestTransparentTLSWithoutSNIIsRefused(t *testing.T) {
	h := newHarness(t)

	conn, err := net.Dial("tcp", h.tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// No ServerName, which is what a client dialling an IP literal sends.
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err == nil {
		t.Error("a TLS connection with no SNI must be refused")
	}
}

// Not-TLS on the TLS port is equally unknowable.
func TestNonTLSOnTLSPortIsRefused(t *testing.T) {
	h := newHarness(t)

	conn, err := net.Dial("tcp", h.tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	if n, err := conn.Read(buf); err == nil && n > 0 {
		t.Errorf("expected the connection to be closed, read %q", buf[:n])
	}
}

// ---- streaming --------------------------------------------------------------

// Many API clients (streaming LLM responses among them) depend on this. A proxy
// that buffers would turn a token stream into one delayed blob, so the first byte
// must arrive well before the last.
func TestStreamedResponseIsNotBuffered(t *testing.T) {
	h := newHarness(t)

	resp, err := h.explicitClient(t).Get("https://allowed.test/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	start := time.Now()
	br := bufio.NewReader(resp.Body)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	firstByte := time.Since(start)

	if _, err := io.ReadAll(br); err != nil {
		t.Fatal(err)
	}
	total := time.Since(start)

	// The origin sleeps 30ms between three chunks, so a streaming proxy delivers
	// the first line in well under the total.
	if firstByte > total/2 {
		t.Errorf("first line took %v of %v total; the response looks buffered", firstByte, total)
	}
}

// ---- events -----------------------------------------------------------------

func TestEveryDecisionIsLoggedAndSanitized(t *testing.T) {
	h := newHarness(t)
	client := h.explicitClient(t)

	resp, err := client.Get("https://allowed.test/v1/messages?api_key=sk-ant-secret")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	resp, err = client.Get("http://evil.test/x?token=leak")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// Give the sink a moment to flush.
	time.Sleep(100 * time.Millisecond)

	body, err := os.ReadFile(events.LogPath(h.runtime))
	if err != nil {
		t.Fatal(err)
	}
	log := string(body)

	if !strings.Contains(log, "allowed.test") || !strings.Contains(log, "evil.test") {
		t.Errorf("both decisions should be recorded:\n%s", log)
	}
	if !strings.Contains(log, "host_not_whitelisted") {
		t.Errorf("the block reason should be recorded:\n%s", log)
	}
	for _, secret := range []string{"sk-ant-secret", "api_key", "token=leak", "?"} {
		if strings.Contains(log, secret) {
			t.Errorf("the event log leaked %q:\n%s", secret, log)
		}
	}
}

// ---- deny-all when there is no policy ---------------------------------------

func TestNoPolicyDeniesEverything(t *testing.T) {
	h := newHarness(t)
	// Replace the store with an empty one: this is the state after a failed first
	// load, and it must not let anything through.
	h.proxy.Store = &policystore.Store{}

	resp, err := h.explicitClient(t).Get("http://allowed.test/hello")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Netjail-Reason"); got != string(cspolicy.ReasonPolicyUnavailable) {
		t.Errorf("reason = %q, want policy_unavailable", got)
	}
	if reqs := h.origin.requests(); len(reqs) != 0 {
		t.Errorf("origin saw %v with no policy loaded", reqs)
	}
}

// Without a CA, TLS cannot be intercepted. Refusing is correct: tunnelling instead
// would silently drop path filtering while appearing to work.
func TestMissingCARefusesRatherThanTunnels(t *testing.T) {
	h := newHarness(t)
	// Build the client first: it needs the CA certificate to establish trust, and
	// the point of the test is a proxy that has lost the ability to use it.
	client := h.explicitClient(t)
	h.proxy.CA = nil

	_, err := client.Get("https://allowed.test/v1/messages")
	if err == nil {
		t.Fatal("expected interception to be refused when no CA is available")
	}
	if reqs := h.origin.requests(); len(reqs) != 0 {
		t.Errorf("origin saw %v with no CA available", reqs)
	}
}
