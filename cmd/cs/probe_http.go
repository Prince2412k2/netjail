package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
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
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: bundlePool(), MinVersion: tls.VersionTLS12},
		},
		// Redirects would leave the origin of the final response ambiguous.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	resp, err := client.Get(url)
	if err != nil {
		// Name the trust source. A request that dies in the TLS handshake looks
		// identical to one that could not connect, and the difference is almost
		// always whether this process could read the CA bundle.
		trust := "CA bundle " + bundlePath()
		if bundlePath() == "" {
			trust = "system roots only (no CA bundle found — interception will fail)"
		}
		fmt.Fprintf(os.Stderr, "cs __probe: %v [trust: %s]\n", err, trust)
		return check.ProbeHTTPFailed
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	// The proxy names its own refusals in a header, so a 403 from the sandbox is
	// never confused with a 403 from the origin.
	if resp.Header.Get("X-Netjail-Reason") != "" {
		fmt.Fprintf(os.Stderr, "cs __probe: blocked by the sandbox: %s\n", resp.Header.Get("X-Netjail-Reason"))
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
func bundlePool() *x509.CertPool {
	path := bundlePath()
	if path == "" {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(body) {
		return nil
	}
	return pool
}
