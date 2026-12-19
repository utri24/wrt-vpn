package xrayapi

import (
	"encoding/binary"
	"errors"
)

// Frame wraps a message in a gRPC length-prefixed frame (uncompressed).
func Frame(msg []byte) []byte {
	out := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(out[1:], uint32(len(msg)))
	return append(out, msg...)
}

// Unframe returns the first message of a gRPC body.
func Unframe(b []byte) ([]byte, error) {
	if len(b) < 5 {
		return nil, errors.New("short grpc frame")
	}
	if b[0] != 0 {
		return nil, errors.New("compressed grpc frame unsupported")
	}
	l := binary.BigEndian.Uint32(b[1:5])
	if uint64(len(b)-5) < uint64(l) {
		return nil, errors.New("truncated grpc message")
	}
	return b[5 : 5+int(l)], nil
}
