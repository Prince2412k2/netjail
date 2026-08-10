package csdns

import (
	"encoding/binary"
	"net"
	"testing"
)

// query builds a minimal DNS query for name/qtype.
func query(id uint16, name string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // standard query, RD set
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT

	for _, label := range splitLabels(name) {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, classIN)
	return msg
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				out = append(out, name[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func server() *Server { return &Server{Answer: net.IPv4(10, 99, 7, 1)} }

func rcodeOf(t *testing.T, reply []byte) int {
	t.Helper()
	if len(reply) < 12 {
		t.Fatalf("reply too short: %d bytes", len(reply))
	}
	return int(binary.BigEndian.Uint16(reply[2:4]) & 0xF)
}

func ancountOf(t *testing.T, reply []byte) int {
	t.Helper()
	return int(binary.BigEndian.Uint16(reply[6:8]))
}

// The sinkhole: every A query resolves to the proxy, whatever the name.
func TestAQueriesResolveToTheProxy(t *testing.T) {
	s := server()
	for _, name := range []string{"api.anthropic.com", "evil.example", "a.b.c.d.e"} {
		reply, err := s.respond(query(0x1234, name, typeA))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := rcodeOf(t, reply); got != rcodeNoError {
			t.Errorf("%s: rcode = %d, want NOERROR", name, got)
		}
		if got := ancountOf(t, reply); got != 1 {
			t.Fatalf("%s: ancount = %d, want 1", name, got)
		}
		// The last four bytes are the A record's address.
		got := net.IP(reply[len(reply)-4:]).String()
		if got != "10.99.7.1" {
			t.Errorf("%s: answered %s, want 10.99.7.1", name, got)
		}
	}
}

func TestReplyEchoesTheQueryID(t *testing.T) {
	reply, err := server().respond(query(0xBEEF, "x.test", typeA))
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(reply[0:2]); got != 0xBEEF {
		t.Errorf("id = %#x, want 0xBEEF", got)
	}
	// QR must be set, or clients discard the message as a query.
	if binary.BigEndian.Uint16(reply[2:4])&0x8000 == 0 {
		t.Error("QR bit is not set, so this is not a response")
	}
}

// IPv6 is disabled in the namespace, so AAAA must say "no such record" rather than
// "no such name" — that is what makes clients fall back to IPv4 promptly.
func TestAAAAIsNoDataNotNXDomain(t *testing.T) {
	reply, err := server().respond(query(1, "x.test", typeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if got := rcodeOf(t, reply); got != rcodeNoError {
		t.Errorf("rcode = %d, want NOERROR", got)
	}
	if got := ancountOf(t, reply); got != 0 {
		t.Errorf("ancount = %d, want 0", got)
	}
}

// TXT, NULL and ANY are the shapes DNS tunnelling uses. Refusing them is what
// closes the channel.
func TestTunnellingQueryTypesAreRefused(t *testing.T) {
	const (
		typeTXT  = 16
		typeNULL = 10
		typeANY  = 255
		typeMX   = 15
	)
	s := server()
	for _, qtype := range []uint16{typeTXT, typeNULL, typeANY, typeMX} {
		reply, err := s.respond(query(1, "exfil.attacker.test", qtype))
		if err != nil {
			t.Fatalf("type %d: %v", qtype, err)
		}
		if got := rcodeOf(t, reply); got != rcodeNotImp {
			t.Errorf("type %d: rcode = %d, want NOTIMP", qtype, got)
		}
		if got := ancountOf(t, reply); got != 0 {
			t.Errorf("type %d: ancount = %d, want 0", qtype, got)
		}
	}
}

func TestMalformedQueriesAreRejected(t *testing.T) {
	s := server()
	cases := map[string][]byte{
		"empty":            {},
		"header only":      make([]byte, 12),
		"truncated header": make([]byte, 5),
	}
	for name, msg := range cases {
		reply, err := s.respond(msg)
		if err != nil {
			continue // rejected outright, which is fine
		}
		if len(reply) > 0 && ancountOf(t, reply) != 0 {
			t.Errorf("%s: a malformed query produced answers", name)
		}
	}
}

// A response arriving on the query port must not be answered, or two sinkholes
// pointed at each other would loop.
func TestResponsesAreNotAnswered(t *testing.T) {
	msg := query(1, "x.test", typeA)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180) // set QR
	if _, err := server().respond(msg); err == nil {
		t.Error("a message with QR set must not be answered")
	}
}

// A compression pointer in a question is malformed, and following pointers is
// where DNS parsers acquire loops.
func TestCompressionPointerInQuestionIsRejected(t *testing.T) {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = append(msg, 0xC0, 0x0C) // pointer instead of a label
	msg = binary.BigEndian.AppendUint16(msg, typeA)
	msg = binary.BigEndian.AppendUint16(msg, classIN)

	reply, err := server().respond(msg)
	if err != nil {
		return
	}
	if rcodeOf(t, reply) != rcodeFormErr {
		t.Errorf("rcode = %d, want FORMERR", rcodeOf(t, reply))
	}
}

func TestNonINClassIsRefused(t *testing.T) {
	msg := query(1, "x.test", typeA)
	binary.BigEndian.PutUint16(msg[len(msg)-2:], 3) // CHAOS
	reply, err := server().respond(msg)
	if err != nil {
		t.Fatal(err)
	}
	if rcodeOf(t, reply) != rcodeNotImp {
		t.Errorf("rcode = %d, want NOTIMP", rcodeOf(t, reply))
	}
}
