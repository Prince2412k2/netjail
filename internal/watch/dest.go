package watch

import (
	"encoding/json"
	"fmt"
)

// Dest is one distinct destination the target attempted to reach, as observed in the
// run's connection log. Host is the domain when the DNS proxy knew it, else the raw IP;
// it is what a saved profile's allow entry is built from. Two attempts collapse to the
// same Dest when they share Host and Port.
type Dest struct {
	Host string
	IP   string
	Port int
}

// Key is the dedup/identity key for a Dest: host:port, matching the format
// `netjail observe` prints for its destination summary.
func (d Dest) Key() string { return fmt.Sprintf("%s:%d", d.Host, d.Port) }

// connLine decodes just the fields a connection record carries in the daemon's JSONL
// log (see internal/logevent's wire shape). DNS records have no "action" field and are
// skipped by the check in parseDest.
type connLine struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Action string `json:"action"`
}

// parseDest turns one JSONL log line into a Dest. ok is false for lines that are not a
// connection attempt — DNS records, blank lines, malformed JSON, or a record with no
// usable host — so the caller can skip them.
func parseDest(line []byte) (d Dest, ok bool) {
	var rec connLine
	if err := json.Unmarshal(line, &rec); err != nil {
		return Dest{}, false
	}
	if rec.Action == "" {
		return Dest{}, false // a DNS record or otherwise not a connection attempt
	}
	host := rec.Domain
	if host == "" {
		host = rec.IP
	}
	if host == "" {
		return Dest{}, false
	}
	return Dest{Host: host, IP: rec.IP, Port: rec.Port}, true
}
