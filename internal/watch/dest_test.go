package watch

import "testing"

func TestParseDest(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		wantOK   bool
		wantHost string
		wantIP   string
		wantPort int
	}{
		{
			name:     "domain known, uses domain as host",
			line:     `{"timestamp":"t","domain":"api.anthropic.com","sni":"","ip":"1.2.3.4","port":443,"action":"block","run_id":"r1"}`,
			wantOK:   true,
			wantHost: "api.anthropic.com",
			wantIP:   "1.2.3.4",
			wantPort: 443,
		},
		{
			name:     "no domain, falls back to ip as host",
			line:     `{"timestamp":"t","domain":"","ip":"5.6.7.8","port":80,"action":"block","run_id":"r1"}`,
			wantOK:   true,
			wantHost: "5.6.7.8",
			wantIP:   "5.6.7.8",
			wantPort: 80,
		},
		{
			name:     "allow action is still a destination",
			line:     `{"timestamp":"t","domain":"github.com","ip":"140.82.112.3","port":443,"action":"allow","run_id":"r1"}`,
			wantOK:   true,
			wantHost: "github.com",
			wantIP:   "140.82.112.3",
			wantPort: 443,
		},
		{
			name:   "DNS record has no action, skipped",
			line:   `{"timestamp":"t","domain":"example.com","ips":["1.2.3.4"],"run_id":"r1"}`,
			wantOK: false,
		},
		{
			name:   "malformed JSON skipped",
			line:   `{not json`,
			wantOK: false,
		},
		{
			name:   "connection with neither domain nor ip skipped",
			line:   `{"timestamp":"t","domain":"","ip":"","port":443,"action":"block"}`,
			wantOK: false,
		},
		{
			name:   "blank line skipped",
			line:   ``,
			wantOK: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, ok := parseDest([]byte(tt.line))
			if ok != tt.wantOK {
				t.Fatalf("parseDest ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if d.Host != tt.wantHost {
				t.Errorf("Host = %q, want %q", d.Host, tt.wantHost)
			}
			if d.IP != tt.wantIP {
				t.Errorf("IP = %q, want %q", d.IP, tt.wantIP)
			}
			if d.Port != tt.wantPort {
				t.Errorf("Port = %d, want %d", d.Port, tt.wantPort)
			}
		})
	}
}

func TestDestKey(t *testing.T) {
	d := Dest{Host: "example.com", IP: "1.2.3.4", Port: 443}
	if got, want := d.Key(), "example.com:443"; got != want {
		t.Fatalf("Key() = %q, want %q", got, want)
	}
}
