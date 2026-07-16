package ipc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/gateway/netjail/internal/api"
)

// maxFrameLen bounds a single frame's payload size, guarding against a malicious or
// broken peer sending a huge length prefix and exhausting memory.
const maxFrameLen = 16 << 20 // 16 MiB

// ErrFrameTooLarge is returned by Decode when a peer advertises a frame length beyond
// maxFrameLen.
var ErrFrameTooLarge = errors.New("ipc: frame exceeds maximum size")

// Encode writes one framed message: a 4-byte length prefix, a 4-byte MsgType tag, and
// the JSON encoding of body.
func Encode(w io.Writer, typ api.MsgType, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("ipc: encode body: %w", err)
	}

	buf := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(4+len(payload)))
	binary.BigEndian.PutUint32(buf[4:8], uint32(typ))
	copy(buf[8:], payload)

	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("ipc: write frame: %w", err)
	}
	return nil
}

// Decode reads one framed message from r, handling partial reads (io.ReadFull), and
// returns the message type and raw JSON body for the caller to unmarshal.
func Decode(r io.Reader) (api.MsgType, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, fmt.Errorf("ipc: read frame length: %w", io.ErrUnexpectedEOF)
		}
		return 0, nil, err // includes io.EOF for a clean close between messages
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen < 4 {
		return 0, nil, fmt.Errorf("ipc: frame length %d too small for type tag", frameLen)
	}
	if frameLen > maxFrameLen {
		return 0, nil, ErrFrameTooLarge
	}

	rest := make([]byte, frameLen)
	if _, err := io.ReadFull(r, rest); err != nil {
		return 0, nil, fmt.Errorf("ipc: read frame body: %w", err)
	}

	typ := api.MsgType(binary.BigEndian.Uint32(rest[0:4]))
	return typ, rest[4:], nil
}

// DecodeInto reads one framed message and unmarshals its JSON body into v.
func DecodeInto(r io.Reader, v any) (api.MsgType, error) {
	typ, body, err := Decode(r)
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return 0, fmt.Errorf("ipc: decode body for type %d: %w", typ, err)
	}
	return typ, nil
}
