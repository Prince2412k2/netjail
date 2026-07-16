package daemon

import "testing"

// buildIPv4TCP crafts a minimal IPv4 header (no options) followed by a TCP header,
// with the given destination IP octets and ports.
func buildIPv4TCP(dst [4]byte, srcPort, dstPort uint16, proto byte) []byte {
	b := make([]byte, 20+20)
	b[0] = 0x45 // version 4, IHL 5 (20 bytes)
	b[9] = proto
	copy(b[12:16], []byte{10, 0, 0, 1}) // src addr, irrelevant here
	copy(b[16:20], dst[:])

	tcp := b[20:]
	tcp[0] = byte(srcPort >> 8)
	tcp[1] = byte(srcPort)
	tcp[2] = byte(dstPort >> 8)
	tcp[3] = byte(dstPort)
	return b
}

func TestParsePacket_TCP(t *testing.T) {
	pkt := buildIPv4TCP([4]byte{93, 184, 216, 34}, 54321, 443, 6)
	ip, port, err := parsePacket(pkt)
	if err != nil {
		t.Fatalf("parsePacket: %v", err)
	}
	if ip != "93.184.216.34" {
		t.Errorf("ip = %q, want 93.184.216.34", ip)
	}
	if port != 443 {
		t.Errorf("port = %d, want 443", port)
	}
}

func TestParsePacket_UDP(t *testing.T) {
	pkt := buildIPv4TCP([4]byte{1, 1, 1, 1}, 5000, 53, 17)
	ip, port, err := parsePacket(pkt)
	if err != nil {
		t.Fatalf("parsePacket: %v", err)
	}
	if ip != "1.1.1.1" || port != 53 {
		t.Errorf("got ip=%q port=%d, want 1.1.1.1/53", ip, port)
	}
}

func TestParsePacket_UnknownProtoNoPort(t *testing.T) {
	pkt := buildIPv4TCP([4]byte{8, 8, 8, 8}, 0, 0, 1) // ICMP
	ip, port, err := parsePacket(pkt)
	if err != nil {
		t.Fatalf("parsePacket: %v", err)
	}
	if ip != "8.8.8.8" || port != 0 {
		t.Errorf("got ip=%q port=%d, want 8.8.8.8/0", ip, port)
	}
}

func TestParsePacket_Truncated(t *testing.T) {
	if _, _, err := parsePacket([]byte{0x45, 0, 0}); err == nil {
		t.Error("expected error for a truncated IPv4 header")
	}
}

func TestParsePacket_NotIPv4(t *testing.T) {
	pkt := make([]byte, 20)
	pkt[0] = 0x65 // version 6
	if _, _, err := parsePacket(pkt); err == nil {
		t.Error("expected error for a non-IPv4 packet")
	}
}

func TestParsePacket_TruncatedTransportHeader(t *testing.T) {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	pkt[9] = 6 // claims TCP but has no transport bytes
	if _, _, err := parsePacket(pkt); err == nil {
		t.Error("expected error for a TCP packet with no transport header bytes")
	}
}
