// Package csdns is the resolver the sandbox sees. It answers every A query with
// the proxy's own address.
//
// This is a sinkhole, not a forwarder, and that is the whole design:
//
//   - No query on behalf of a sandboxed process ever leaves the host, so DNS
//     cannot be used as a covert channel. A forwarding resolver would happily
//     carry data out inside the names it looked up.
//   - The answer contains nothing the caller influenced, so a hostile response
//     cannot be smuggled back in.
//   - It needs no upstream resolution at all, which means it cannot fail in a way
//     that leaves the sandbox half-working.
//
// Containment does not depend on any of this. Every connection to port 80 or 443
// is redirected to the proxy regardless of the address the client resolved, and
// the proxy decides from the SNI or the Host header. The sinkhole simply removes
// a channel that was never needed.
//
// The real name resolution happens in the proxy, in the host namespace, using the
// host's own resolver — one place, as the design requires.
//
// AAAA queries are answered NOERROR with no records, which is the correct way to
// say "this name has no IPv6 address"; IPv6 is disabled in the namespace, so
// clients must fall back to IPv4. Every other query type is NOTIMP.
package csdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// DNS response codes.
const (
	rcodeNoError = 0
	rcodeFormErr = 1
	rcodeNotImp  = 4
)

// Query types we distinguish.
const (
	typeA    = 1
	typeAAAA = 28
	classIN  = 1
)

// answerTTL is short so that a policy change is never masked by a cached answer.
// Since every name resolves to the same address, there is nothing to gain from a
// long TTL anyway.
const answerTTL = 30

// maxMessage bounds a UDP DNS message. Anything larger is not something we serve.
const maxMessage = 512

// readTimeout keeps a wedged socket from pinning the serve loop.
const readTimeout = 5 * time.Second

// Server answers DNS queries with a fixed address.
type Server struct {
	// Answer is the address returned for every A query: the proxy's veth address.
	Answer net.IP

	// Logf reports malformed or unsupported queries. Optional.
	Logf func(format string, args ...any)
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Serve reads queries from pc until it is closed.
func (s *Server) Serve(pc net.PacketConn, stop <-chan struct{}) error {
	if s.Answer.To4() == nil {
		return fmt.Errorf("csdns: Answer must be an IPv4 address, got %v", s.Answer)
	}

	go func() {
		<-stop
		pc.Close()
	}()

	buf := make([]byte, maxMessage)
	for {
		if err := pc.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			return err
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				select {
				case <-stop:
					return nil
				default:
					continue
				}
			}
			select {
			case <-stop:
				return nil
			default:
				return fmt.Errorf("csdns: read: %w", err)
			}
		}

		reply, err := s.respond(buf[:n])
		if err != nil {
			s.logf("dropping query from %v: %v", addr, err)
			continue
		}
		if _, err := pc.WriteTo(reply, addr); err != nil {
			s.logf("replying to %v: %v", addr, err)
		}
	}
}

// respond builds the reply for one query message.
func (s *Server) respond(msg []byte) ([]byte, error) {
	if len(msg) < 12 {
		return nil, errors.New("message shorter than a DNS header")
	}

	id := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	qdcount := binary.BigEndian.Uint16(msg[4:6])

	// QR set means this is a response, not a query; we do not reply to those.
	if flags&0x8000 != 0 {
		return nil, errors.New("message is a response, not a query")
	}
	if qdcount != 1 {
		// Exactly one question is what every real client sends. Multi-question
		// messages are not something to improvise on.
		return s.header(id, flags, rcodeFormErr, 0), nil
	}

	qname, off, err := skipName(msg, 12)
	if err != nil {
		return s.header(id, flags, rcodeFormErr, 0), nil
	}
	if off+4 > len(msg) {
		return s.header(id, flags, rcodeFormErr, 0), nil
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	qclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
	questionEnd := off + 4

	if qclass != classIN {
		return s.reply(msg, questionEnd, id, flags, rcodeNotImp, false), nil
	}

	switch qtype {
	case typeA:
		return s.reply(msg, questionEnd, id, flags, rcodeNoError, true), nil
	case typeAAAA:
		// NOERROR with no answers: the name exists, it has no IPv6 address. This is
		// what makes clients fall back to IPv4 promptly rather than retrying.
		return s.reply(msg, questionEnd, id, flags, rcodeNoError, false), nil
	default:
		// TXT, NULL, ANY and friends are the shapes DNS tunnelling uses. Refusing
		// them costs nothing real and closes the channel.
		s.logf("refusing query type %d for %q", qtype, qname)
		return s.reply(msg, questionEnd, id, flags, rcodeNotImp, false), nil
	}
}

// header builds a bare response with no question echoed, for messages too
// malformed to quote back.
func (s *Server) header(id, reqFlags uint16, rcode int, ancount uint16) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], responseFlags(reqFlags, rcode))
	binary.BigEndian.PutUint16(out[6:8], ancount)
	return out
}

// reply builds a response echoing the question, optionally with one A answer.
func (s *Server) reply(msg []byte, questionEnd int, id, reqFlags uint16, rcode int, withAnswer bool) []byte {
	var ancount uint16
	if withAnswer {
		ancount = 1
	}

	out := make([]byte, 0, questionEnd+16)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], responseFlags(reqFlags, rcode))
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(hdr[6:8], ancount)
	out = append(out, hdr...)
	out = append(out, msg[12:questionEnd]...) // echo the question verbatim

	if !withAnswer {
		return out
	}

	// A compression pointer to the question's name at offset 12, which is where it
	// always is in a single-question message.
	answer := make([]byte, 0, 16)
	answer = append(answer, 0xC0, 0x0C)
	answer = binary.BigEndian.AppendUint16(answer, typeA)
	answer = binary.BigEndian.AppendUint16(answer, classIN)
	answer = binary.BigEndian.AppendUint32(answer, answerTTL)
	answer = binary.BigEndian.AppendUint16(answer, 4)
	answer = append(answer, s.Answer.To4()...)

	return append(out, answer...)
}

// responseFlags builds the response flag word: QR set, the request's opcode and RD
// bit preserved, RA set, and the given rcode.
func responseFlags(reqFlags uint16, rcode int) uint16 {
	const (
		qr = 1 << 15
		ra = 1 << 7
		rd = 1 << 8
	)
	opcode := reqFlags & 0x7800
	return uint16(qr | int(opcode) | int(reqFlags&rd) | ra | (rcode & 0xF))
}

// skipName walks a DNS name and returns it in dotted form plus the offset just
// past it.
//
// Compression pointers are rejected rather than followed: a question's name is
// never compressed in a well-formed query, and following pointers is where DNS
// parsers acquire their loops and their crashes.
func skipName(msg []byte, off int) (string, int, error) {
	var name []byte
	for {
		if off >= len(msg) {
			return "", 0, errors.New("name runs past the end of the message")
		}
		length := int(msg[off])
		if length == 0 {
			return string(name), off + 1, nil
		}
		if length&0xC0 != 0 {
			return "", 0, errors.New("compressed or reserved label in a question")
		}
		off++
		if off+length > len(msg) {
			return "", 0, errors.New("label runs past the end of the message")
		}
		if len(name) > 0 {
			name = append(name, '.')
		}
		name = append(name, msg[off:off+length]...)
		off += length
		if len(name) > 255 {
			return "", 0, errors.New("name longer than 255 bytes")
		}
	}
}
