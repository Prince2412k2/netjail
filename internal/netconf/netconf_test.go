package netconf

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("built-in defaults must validate, got %v", err)
	}
}

func TestValidateRejectsUnsafeConfigs(t *testing.T) {
	tests := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{
			name: "ends in different subnets",
			mut:  func(c *Config) { c.NSIP = net.IPv4(10, 99, 8, 2) },
			want: "same /30",
		},
		{
			name: "identical addresses",
			mut:  func(c *Config) { c.NSIP = c.HostIP },
			want: "must differ",
		},
		{
			name: "identical interface names",
			mut:  func(c *Config) { c.NSIf = c.HostIf },
			want: "must differ",
		},
		{
			// A privileged port would force the proxy to run with a capability or
			// as root, which the whole design exists to avoid.
			name: "privileged proxy port",
			mut:  func(c *Config) { c.HTTPSPort = 443 },
			want: "no privileges",
		},
		{
			name: "colliding proxy ports",
			mut:  func(c *Config) { c.DNSPort = c.HTTPPort },
			want: "must all differ",
		},
		{
			name: "interface name with a shell metacharacter",
			mut:  func(c *Config) { c.HostIf = "netjail0; rm -rf /" },
			want: "not a valid interface name",
		},
		{
			name: "interface name too long for the kernel",
			mut:  func(c *Config) { c.HostIf = strings.Repeat("a", 16) },
			want: "not a valid interface name",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mut(&c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("expected rejection, got nil")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadMissingFileYieldsDefaults(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "absent.conf"))
	if err != nil {
		t.Fatalf("a missing config file must not be an error, got %v", err)
	}
	if got.Namespace != Default().Namespace {
		t.Fatalf("namespace = %q, want %q", got.Namespace, Default().Namespace)
	}
}

func TestLoadOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net.conf")
	body := "# comment\n\nnamespace = other-net\nhttp_port=9090\nhost_ip = 10.50.0.1\nns_ip = 10.50.0.2\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Namespace != "other-net" {
		t.Errorf("namespace = %q, want other-net", got.Namespace)
	}
	if got.HTTPPort != 9090 {
		t.Errorf("http_port = %d, want 9090", got.HTTPPort)
	}
	if !got.HostIP.Equal(net.IPv4(10, 50, 0, 1)) {
		t.Errorf("host_ip = %v, want 10.50.0.1", got.HostIP)
	}
}

// A typo in a key must be loud. Silently ignoring it would leave the namespace on
// an address the operator did not intend while every rule followed the wrong plan.
func TestLoadRejectsUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net.conf")
	if err := os.WriteFile(path, []byte("hostip = 10.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("expected unknown key error, got %v", err)
	}
}

func TestLoadRejectsMalformedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net.conf")
	if err := os.WriteFile(path, []byte("this is not a pair\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a malformed line")
	}
}

func TestDerivedPaths(t *testing.T) {
	c := Default()
	if got, want := c.NSPath(), "/run/netns/netjail"; got != want {
		t.Errorf("NSPath = %q, want %q", got, want)
	}
	if got, want := c.Subnet().String(), "10.99.7.0/30"; got != want {
		t.Errorf("Subnet = %q, want %q", got, want)
	}
	if got, want := c.HostAddr(c.HTTPSPort), "10.99.7.1:47443"; got != want {
		t.Errorf("HostAddr = %q, want %q", got, want)
	}
}
