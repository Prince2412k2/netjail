package csca

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func generated(t *testing.T) (dir string, ca *CA) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "ca")
	if err := Generate(dir); err != nil {
		t.Fatal(err)
	}
	ca, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, ca
}

// The CA key is the one secret in the design; it must not be group- or
// world-readable.
func TestKeyIsPrivate(t *testing.T) {
	dir, _ := generated(t)
	st, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("CA key mode is %o, want 600", perm)
	}
}

// pathlen:0 means a leaked key cannot mint an intermediate and widen the damage.
func TestCACannotSignAnotherCA(t *testing.T) {
	_, ca := generated(t)
	if !ca.cert.IsCA {
		t.Fatal("the CA certificate is not marked as a CA")
	}
	if !ca.cert.MaxPathLenZero {
		t.Error("CA should be pathlen:0 so it cannot sign an intermediate")
	}
	if ca.cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA should be able to sign certificates")
	}
}

// The bundle must be the system roots PLUS ours. Handing a tool only our CA would
// make it distrust the whole public Internet.
func TestBundleExtendsRatherThanReplacesSystemRoots(t *testing.T) {
	dir, _ := generated(t)

	bundle, err := os.ReadFile(filepath.Join(dir, BundleFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		t.Fatal("the bundle contains no usable certificates")
	}

	var systemBytes []byte
	for _, p := range systemRoots {
		if b, err := os.ReadFile(p); err == nil {
			systemBytes = b
			break
		}
	}
	if systemBytes == nil {
		t.Skip("no system CA bundle on this machine")
	}
	if len(bundle) <= len(systemBytes) {
		t.Errorf("bundle is %d bytes, system roots are %d; ours should be appended",
			len(bundle), len(systemBytes))
	}
}

// A minted leaf must chain to the CA and be accepted for the host it names.
func TestLeafVerifiesAgainstTheCA(t *testing.T) {
	_, ca := generated(t)

	leaf, err := ca.LeafFor("api.anthropic.com")
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)

	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{
		DNSName: "api.anthropic.com",
		Roots:   pool,
	}); err != nil {
		t.Fatalf("leaf does not verify: %v", err)
	}

	// A leaf for one host must not be accepted for another.
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "evil.com", Roots: pool}); err == nil {
		t.Error("a leaf for api.anthropic.com was accepted for evil.com")
	}
}

// A modern client ignores CommonName, so an IP literal has to land in
// IPAddresses rather than DNSNames or the certificate is useless for it.
func TestLeafForIPUsesIPSAN(t *testing.T) {
	_, ca := generated(t)
	leaf, err := ca.LeafFor("10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.IPAddresses) != 1 || parsed.IPAddresses[0].String() != "10.0.0.5" {
		t.Errorf("IP SAN = %v, want [10.0.0.5]", parsed.IPAddresses)
	}
	if len(parsed.DNSNames) != 0 {
		t.Errorf("an IP literal must not become a DNS name, got %v", parsed.DNSNames)
	}
}

// The chain must include the CA so a client holding it as a trust anchor can build
// a path without having the intermediate itself.
func TestLeafChainIncludesTheCA(t *testing.T) {
	_, ca := generated(t)
	leaf, err := ca.LeafFor("x.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.Certificate) != 2 {
		t.Fatalf("chain has %d certificates, want 2 (leaf + CA)", len(leaf.Certificate))
	}
}

func TestLeafIsCachedPerHost(t *testing.T) {
	_, ca := generated(t)

	first, err := ca.LeafFor("a.test")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ca.LeafFor("a.test")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Error("the same host should return the cached certificate")
	}

	other, err := ca.LeafFor("b.test")
	if err != nil {
		t.Fatal(err)
	}
	if other == first {
		t.Error("different hosts must not share a certificate")
	}
}

// A real TLS handshake, since that is the only thing that proves the certificate
// is usable rather than merely well-formed.
func TestLeafWorksInARealHandshake(t *testing.T) {
	_, ca := generated(t)

	leaf, err := ca.LeafFor("allowed.test")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errs := make(chan error, 2)
	go func() {
		s := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{*leaf}})
		errs <- s.Handshake()
	}()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: "allowed.test", RootCAs: pool})
		errs <- c.Handshake()
	}()
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
	}
}

func TestLoadRejectsMissingAndCorruptCA(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("loading from an empty directory should fail")
	}

	dir := filepath.Join(t.TempDir(), "ca")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{KeyFile, CertFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("not pem"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(dir); err == nil {
		t.Error("loading a corrupt CA should fail")
	}
}

func TestExists(t *testing.T) {
	dir, _ := generated(t)
	if !Exists(dir) {
		t.Error("Exists should be true for a generated CA")
	}
	if Exists(t.TempDir()) {
		t.Error("Exists should be false for an empty directory")
	}
}
