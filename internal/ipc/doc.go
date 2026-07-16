// Package ipc implements the unix-domain-socket transport between the netjail CLI and
// the netjaild daemon: socket lifecycle and permissions, message framing, peer-credential
// extraction, and the client/server helpers built on top of api's message types.
//
// Wire format: each frame is a 4-byte big-endian length prefix, followed by that many
// bytes of payload. The payload is a 4-byte big-endian api.MsgType tag followed by a JSON
// body. Frames are written and read independently, so multiple messages may be sent over
// one connection and partial reads are handled by the framing layer.
package ipc
