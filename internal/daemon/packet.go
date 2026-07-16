package daemon

import (
	"errors"
	"fmt"
	"net"
)

// parsePacket extracts the destination IP and (for TCP/UDP) destination port from a
// raw IPv4 packet as delivered by NFLOG's CopyPacket mode. Ports for other protocols
// come back as 0 with no error, since NFLOG payloads aren't guaranteed to be TCP/UDP.
func parsePacket(b []byte) (dstIP string, dstPort int, err error) {
	if len(b) < 20 {
		return "", 0, fmt.Errorf("daemon: packet too short for an IPv4 header (%d bytes)", len(b))
	}
	version := b[0] >> 4
	if version != 4 {
		return "", 0, fmt.Errorf("daemon: unsupported IP version %d (only IPv4 NFLOG payloads are parsed)", version)
	}

	ihl := int(b[0]&0x0F) * 4
	if ihl < 20 || len(b) < ihl {
		return "", 0, errors.New("daemon: truncated or invalid IPv4 header")
	}

	dst := net.IP(b[16:20]).String()

	proto := b[9]
	switch proto {
	case 6, 17: // TCP, UDP: source port and dest port are the header's first two 16-bit fields.
		if len(b) < ihl+4 {
			return dst, 0, errors.New("daemon: truncated TCP/UDP header")
		}
		port := int(b[ihl+2])<<8 | int(b[ihl+3])
		return dst, port, nil
	default:
		return dst, 0, nil
	}
}
