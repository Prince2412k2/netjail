// Package csca manages the local certificate authority used to intercept TLS.
//
// Interception is what makes path rules possible on HTTPS: without terminating
// TLS the proxy sees only the SNI, so it can allow or deny a host but never a
// path. The cost is a CA whose key can forge certificates for the sandboxed
// process, so:
//
//   - The key lives in the user's own config directory at mode 0600. Anyone who
//     can read it is already the user.
//   - The host trust store is never modified. Trust is injected only into the
//     sandboxed process's environment (see internal/shellenv), so nothing outside
//     `netjail run` will ever accept a certificate this CA issued.
//   - Upstream verification is unaffected. The proxy dials origins with full
//     verification against the system roots; interception does not weaken the
//     connection the data actually travels over.
package csca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// File names within the CA directory.
const (
	KeyFile    = "ca.key"
	CertFile   = "ca.crt"
	BundleFile = "bundle.crt"
)

// systemRoots are the usual locations of the distribution CA bundle, tried in
// order. The bundle we hand to sandboxed tools is the system roots plus ours, so
// that setting SSL_CERT_FILE does not shrink what a process trusts.
var systemRoots = []string{
	"/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine
	"/etc/pki/tls/certs/ca-bundle.crt",   // Fedora, RHEL
	"/etc/ssl/ca-bundle.pem",             // openSUSE
}

// CA issues short-lived leaf certificates for intercepted hosts.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
	dir  string

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// Generate creates a new CA in dir, overwriting any existing one.
//
// P-256 rather than RSA: every client we care about supports it, keys and
// handshakes are cheaper, and minting a leaf per host happens on a live
// connection where latency is visible.
func Generate(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("csca: creating %s: %w", dir, err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("csca: generating key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "netjail local CA",
			Organization: []string{"netjail"},
		},
		NotBefore: now.Add(-time.Hour), // tolerate small clock skew
		NotAfter:  now.AddDate(10, 0, 0),

		IsCA:                  true,
		BasicConstraintsValid: true,
		// pathlen:0 — this CA may sign leaves but never another CA, so a leaked
		// key cannot be used to mint an intermediate and widen the damage.
		MaxPathLen:     0,
		MaxPathLenZero: true,
		KeyUsage:       x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("csca: signing CA certificate: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("csca: marshalling key: %w", err)
	}

	// 0600 on the key: it is the one secret in this design.
	if err := writePEM(filepath.Join(dir, KeyFile), "EC PRIVATE KEY", keyDER, 0o600); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, CertFile), "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	return writeBundle(dir, der)
}

// writeBundle concatenates the system roots with our CA.
//
// Handing a tool only our CA would make it distrust the entire public Internet,
// which is a far worse outcome than the problem interception solves.
func writeBundle(dir string, caDER []byte) error {
	var body []byte
	for _, p := range systemRoots {
		b, err := os.ReadFile(p)
		if err == nil {
			body = append(body, b...)
			break
		}
	}
	if len(body) == 0 {
		return fmt.Errorf("csca: no system CA bundle found in %v; install ca-certificates", systemRoots)
	}
	body = append(body, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	path := filepath.Join(dir, BundleFile)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		return fmt.Errorf("csca: writing %s: %w", path, err)
	}
	return nil
}

func writePEM(path, blockType string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("csca: writing %s: %w", path, err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		return fmt.Errorf("csca: encoding %s: %w", path, err)
	}
	// Re-assert the mode: an existing file keeps its old permissions through
	// O_CREATE, so a key that was once 0644 would stay readable.
	return os.Chmod(path, mode)
}

// Load opens an existing CA.
func Load(dir string) (*CA, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return nil, fmt.Errorf("csca: reading CA certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, fmt.Errorf("csca: reading CA key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil {
		return nil, fmt.Errorf("csca: CA files in %s are not valid PEM", dir)
	}

	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("csca: parsing CA certificate: %w", err)
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("csca: parsing CA key: %w", err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("csca: certificate in %s is not a CA", dir)
	}
	if time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("csca: CA expired on %s; regenerate with `netjail setup-ca --rotate`", cert.NotAfter.Format(time.DateOnly))
	}

	return &CA{
		cert:  cert,
		key:   key,
		der:   certBlock.Bytes,
		dir:   dir,
		cache: make(map[string]*tls.Certificate),
	}, nil
}

// Exists reports whether a usable CA is present.
func Exists(dir string) bool {
	_, err := Load(dir)
	return err == nil
}

// Dir reports where this CA was loaded from.
func (c *CA) Dir() string { return c.dir }

// NotAfter reports the CA's expiry, for netjail status.
func (c *CA) NotAfter() time.Time { return c.cert.NotAfter }

// maxCachedLeaves bounds the certificate cache. A workstation talks to a handful
// of hosts; the cap exists so that a process fanning out to many names cannot grow
// the map without limit.
const maxCachedLeaves = 512

// LeafFor returns a certificate for host, minting and caching it on first use.
func (c *CA) LeafFor(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	if cert, ok := c.cache[host]; ok {
		c.mu.Unlock()
		return cert, nil
	}
	c.mu.Unlock()

	cert, err := c.mint(host)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cache) >= maxCachedLeaves {
		// Clearing wholesale rather than tracking recency: the cost of a miss is
		// one signature, and this keeps the cache free of bookkeeping that could
		// itself be wrong.
		c.cache = make(map[string]*tls.Certificate, maxCachedLeaves)
	}
	c.cache[host] = cert
	return cert, nil
}

func (c *CA) mint(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("csca: leaf key for %s: %w", host, err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		// Short-lived: a leaf that escaped the process is useless within days, and
		// nothing depends on these outliving a session.
		NotAfter:              now.AddDate(0, 0, 30),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	// A modern client ignores CommonName entirely, so the SAN is what actually
	// matters. An IP literal must go in IPAddresses, not DNSNames.
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("csca: signing leaf for %s: %w", host, err)
	}

	return &tls.Certificate{
		// The chain includes our CA so a client that has it as a trust anchor can
		// build a path without holding the intermediate itself.
		Certificate: [][]byte{der, c.der},
		PrivateKey:  key,
		Leaf:        tmpl,
	}, nil
}

func randomSerial() (*big.Int, error) {
	// 128 bits, per the CA/Browser Forum guidance on serial entropy. Overkill for
	// a local CA, but there is no reason to be sloppy about it.
	max := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, fmt.Errorf("csca: generating serial: %w", err)
	}
	return n, nil
}

// DefaultDir is the CA location under the user's config directory.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("csca: locating home directory: %w", err)
	}
	return filepath.Join(home, ".config", "netjail", "ca"), nil
}
