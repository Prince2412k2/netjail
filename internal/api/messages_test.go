package api

import (
	"encoding/json"
	"testing"
)

// Locks the wire shape of the primary request: it must survive a JSON round-trip with
// every field intact, since ipc frames these as JSON bodies.
func TestSetupRequestRoundTrip(t *testing.T) {
	in := SetupRequest{
		Policy: Policy{
			Allow: []AllowEntry{
				{Raw: "api.anthropic.com", Kind: EntryDomain},
				{Raw: "*.githubusercontent.com", Kind: EntryWildcard},
				{Raw: "10.0.0.0/8", Kind: EntryCIDR},
				{Raw: "1.1.1.1", Kind: EntryIP},
			},
			Logging: Logging{DNS: true, Connections: true},
		},
		Binary: "curl",
		Mode:   ModeEnforce,
	}

	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out SetupRequest
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if out.Binary != in.Binary || out.Mode != in.Mode {
		t.Fatalf("scalar mismatch: %+v", out)
	}
	if len(out.Policy.Allow) != len(in.Policy.Allow) {
		t.Fatalf("allow len = %d, want %d", len(out.Policy.Allow), len(in.Policy.Allow))
	}
	for i, e := range out.Policy.Allow {
		if e != in.Policy.Allow[i] {
			t.Fatalf("allow[%d] = %+v, want %+v", i, e, in.Policy.Allow[i])
		}
	}
	if out.Policy.Logging != in.Policy.Logging {
		t.Fatalf("logging = %+v, want %+v", out.Policy.Logging, in.Policy.Logging)
	}
}
