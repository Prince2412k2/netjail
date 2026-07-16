// Package sniff parses the SNI hostname and ALPN protocol list out of a raw
// TLS ClientHello, for connection logging (FR-012a). It does no network I/O.
package sniff

import (
	"encoding/binary"
	"errors"
)

// ErrNotClientHello is returned when b does not contain a well-formed TLS
// handshake ClientHello, including truncated input. Callers should ignore
// the connection's SNI/ALPN and continue.
var ErrNotClientHello = errors.New("sniff: not a TLS ClientHello")

const (
	recordTypeHandshake      = 22
	handshakeTypeClientHello = 1

	extServerName = 0
	extALPN       = 16
)

// ParseClientHello extracts the SNI hostname and ALPN protocol list from the
// TLS record + handshake ClientHello in b. b need only contain the first
// record of the connection (a ClientHello always fits in one record in
// practice); extra trailing bytes are ignored.
func ParseClientHello(b []byte) (sni string, alpn []string, err error) {
	// TLS record header: type(1) version(2) length(2)
	if len(b) < 5 {
		return "", nil, ErrNotClientHello
	}
	if b[0] != recordTypeHandshake {
		return "", nil, ErrNotClientHello
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	rec := b[5:]
	if recLen > len(rec) {
		return "", nil, ErrNotClientHello
	}
	rec = rec[:recLen]

	// Handshake header: type(1) length(3)
	if len(rec) < 4 {
		return "", nil, ErrNotClientHello
	}
	if rec[0] != handshakeTypeClientHello {
		return "", nil, ErrNotClientHello
	}
	hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
	body := rec[4:]
	if hsLen > len(body) {
		return "", nil, ErrNotClientHello
	}
	body = body[:hsLen]

	// client_version(2) random(32)
	if len(body) < 34 {
		return "", nil, ErrNotClientHello
	}
	p := body[34:]

	// session_id
	p, err = skipLenPrefixed(p, 1)
	if err != nil {
		return "", nil, err
	}
	// cipher_suites
	p, err = skipLenPrefixed(p, 2)
	if err != nil {
		return "", nil, err
	}
	// compression_methods
	p, err = skipLenPrefixed(p, 1)
	if err != nil {
		return "", nil, err
	}

	if len(p) == 0 {
		// no extensions present; valid ClientHello, just nothing to extract
		return "", nil, nil
	}
	if len(p) < 2 {
		return "", nil, ErrNotClientHello
	}
	extsLen := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if extsLen > len(p) {
		return "", nil, ErrNotClientHello
	}
	p = p[:extsLen]

	for len(p) > 0 {
		if len(p) < 4 {
			return "", nil, ErrNotClientHello
		}
		extType := binary.BigEndian.Uint16(p[:2])
		extLen := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if extLen > len(p) {
			return "", nil, ErrNotClientHello
		}
		extData := p[:extLen]
		p = p[extLen:]

		switch extType {
		case extServerName:
			sni, err = parseServerName(extData)
			if err != nil {
				return "", nil, err
			}
		case extALPN:
			alpn, err = parseALPN(extData)
			if err != nil {
				return "", nil, err
			}
		}
	}

	return sni, alpn, nil
}

// skipLenPrefixed reads a length-prefixed field (prefixLen bytes of big-endian
// length) and returns the remainder of b after it.
func skipLenPrefixed(b []byte, prefixLen int) ([]byte, error) {
	if len(b) < prefixLen {
		return nil, ErrNotClientHello
	}
	var n int
	switch prefixLen {
	case 1:
		n = int(b[0])
	case 2:
		n = int(binary.BigEndian.Uint16(b[:2]))
	default:
		return nil, ErrNotClientHello
	}
	b = b[prefixLen:]
	if n > len(b) {
		return nil, ErrNotClientHello
	}
	return b[n:], nil
}

func parseServerName(d []byte) (string, error) {
	if len(d) < 2 {
		return "", ErrNotClientHello
	}
	listLen := int(binary.BigEndian.Uint16(d[:2]))
	d = d[2:]
	if listLen > len(d) {
		return "", ErrNotClientHello
	}
	d = d[:listLen]

	for len(d) > 0 {
		if len(d) < 3 {
			return "", ErrNotClientHello
		}
		nameType := d[0]
		nameLen := int(binary.BigEndian.Uint16(d[1:3]))
		d = d[3:]
		if nameLen > len(d) {
			return "", ErrNotClientHello
		}
		name := d[:nameLen]
		d = d[nameLen:]
		if nameType == 0 {
			return string(name), nil
		}
	}
	return "", nil
}

func parseALPN(d []byte) ([]string, error) {
	if len(d) < 2 {
		return nil, ErrNotClientHello
	}
	listLen := int(binary.BigEndian.Uint16(d[:2]))
	d = d[2:]
	if listLen > len(d) {
		return nil, ErrNotClientHello
	}
	d = d[:listLen]

	var protos []string
	for len(d) > 0 {
		protoLen := int(d[0])
		d = d[1:]
		if protoLen > len(d) {
			return nil, ErrNotClientHello
		}
		protos = append(protos, string(d[:protoLen]))
		d = d[protoLen:]
	}
	return protos, nil
}
