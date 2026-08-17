package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gateway/netjail/internal/check"
)

// probeHTTP makes one request from inside the namespace and reports what the
// sandbox did with it.
//
// It deliberately does not care whether the origin returned 200 or 401: reaching
// the origin at all is the fact under test. What matters is distinguishing "the
// sandbox refused this" from "the sandbox forwarded it".
func probeHTTP(url string) int {
	pool, trust := bundlePool()
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
		// Redirects would leave the origin of the final response ambiguous.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	resp, err := client.Get(url)
	if err != nil {
		// One line, not three. A request that dies in the TLS handshake looks
		// identical to one that could not connect, so both halves have to travel
		// together: what we were willing to trust, and what the far end presented.
		// Splitting them across lines meant the reader kept only the first and threw
		// away the half that explained the failure.
		msg := err.Error()
		if strings.Contains(msg, "certificate") {
			msg += " | " + peerIssuer(url)
		}
		fmt.Fprintf(os.Stderr, "%s | trust=%s\n", msg, trust)
		return check.ProbeHTTPFailed
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	// The proxy names its own refusals in a header, so a 403 from the sandbox is
	// never confused with a 403 from the origin.
	if resp.Header.Get("X-Netjail-Reason") != "" {
		fmt.Fprintf(os.Stderr, "netjail __probe: blocked by the sandbox: %s\n", resp.Header.Get("X-Netjail-Reason"))
		return check.ProbeHTTPBlocked
	}
	return check.ProbeHTTPReached
}

// probeBundleEnv carries the CA bundle path from the process that launched the
// probe. The launcher has already resolved it — it read the policy from the same
// directory — so the probe must not work it out again: it is reached through
// netjail-enter, and any difference in environment along the way would silently
// downgrade it to system roots, which then rejects the intercepted certificate and
// looks exactly like a connection failure.
const probeBundleEnv = "NETJAIL_PROBE_CA_BUNDLE"

// bundlePath returns the CA bundle to trust: the one handed down if present,
// otherwise the one this process can derive.
func bundlePath() string {
	if p := os.Getenv(probeBundleEnv); p != "" {
		return p
	}
	return caBundlePath()
}

// bundlePool builds a trust pool from the CA bundle if one exists, so an
// intercepted request verifies. Without it the pool is nil, meaning system roots,
// which is the correct behaviour when there is no CA to trust.
//
// It also returns a description of what happened, because "which certificates do I
// trust" is the question every interception failure turns out to be about, and
// reporting only the path was not enough to tell a loaded pool from an empty one.
func bundlePool() (*x509.CertPool, string) {
	path := bundlePath()
	if path == "" {
		return nil, "system roots only (no CA bundle path)"
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Sprintf("system roots only (cannot read %s: %v)", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(body) {
		return nil, fmt.Sprintf("system roots only (%s has no usable certificates, %d bytes)", path, len(body))
	}
	return pool, fmt.Sprintf("%s (%d subjects)", path, len(pool.Subjects()))
}

// peerIssuer reports who signed the certificate the far end presents, without
// verifying it. It answers the question the error message cannot: are we talking to
// the interception proxy, or did we somehow reach the real origin?
func peerIssuer(url string) string {
	host := strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	if i := strings.IndexAny(host, "/:"); i >= 0 {
		host = host[:i]
	}
	conn, err := tls.Dial("tcp", host+":443", &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // diagnostic only: we are reporting the chain, not trusting it
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		return "could not retrieve peer certificate: " + err.Error()
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "peer presented no certificate"
	}
	return fmt.Sprintf("peer cert subject=%q issuer=%q", certs[0].Subject.CommonName, certs[0].Issuer.CommonName)
}
