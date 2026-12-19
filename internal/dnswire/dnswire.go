// Package dnswire is a minimal DNS client: it builds a single-question query,
// parses the header, question, answer and authority sections of a response,
// and exchanges one query over UDP. It deliberately supports no EDNS, no TCP
// and no additional-section decoding.
package dnswire

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Record types and classes used by the fleet DNS tooling.
const (
	TypeA     uint16 = 1
	TypeSOA   uint16 = 6
	ClassINET uint16 = 1
)

const (
	headerLen   = 12
	maxNameLen  = 255
	maxLabelLen = 63
	maxPointers = 64
	maxDatagram = 4096
)

// RR is a resource record header; the RDATA is not retained.
type RR struct {
	Name        string
	Type, Class uint16
	TTL         uint32
}

// Response is a parsed DNS message. Names are lower-cased and fully qualified
// (trailing dot; the root is ".").
type Response struct {
	ID        uint16
	QR, TC    bool
	RCode     int
	QName     string
	QType     uint16
	QClass    uint16
	Answers   []RR
	Authority []RR
}

// ErrMalformed is wrapped by every Parse error.
var ErrMalformed = errors.New("dnswire: malformed message")

// normalize lower-cases name and ensures a trailing dot.
func normalize(name string) string {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// BuildQuery returns a wire-format query with RD=1, one question and no EDNS.
// The name "." is the root. Labels must be 1..63 bytes and the encoded name at
// most 255 bytes.
func BuildQuery(id uint16, name string, qtype, qclass uint16) ([]byte, error) {
	enc, err := encodeName(name)
	if err != nil {
		return nil, err
	}
	b := make([]byte, headerLen, headerLen+len(enc)+4)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	b = append(b, enc...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, qclass)
	return b, nil
}

func encodeName(name string) ([]byte, error) {
	if name == "." {
		return []byte{0}, nil
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return nil, errors.New("dnswire: empty name")
	}
	var out []byte
	for _, l := range strings.Split(name, ".") {
		if len(l) == 0 || len(l) > maxLabelLen {
			return nil, fmt.Errorf("dnswire: bad label length %d in %q", len(l), name)
		}
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	out = append(out, 0)
	if len(out) > maxNameLen {
		return nil, fmt.Errorf("dnswire: name too long (%d bytes)", len(out))
	}
	return out, nil
}

// Parse decodes the header, the first question, and the answer and authority
// sections of b. The additional section is ignored. Compression pointers are
// bounds-checked and loop-protected; Parse never panics.
func Parse(b []byte) (Response, error) {
	var r Response
	if len(b) < headerLen {
		return r, fmt.Errorf("%w: short header (%d bytes)", ErrMalformed, len(b))
	}
	r.ID = binary.BigEndian.Uint16(b[0:])
	flags := binary.BigEndian.Uint16(b[2:])
	r.QR = flags&0x8000 != 0
	r.TC = flags&0x0200 != 0
	r.RCode = int(flags & 0x000f)
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	ns := int(binary.BigEndian.Uint16(b[8:]))

	off := headerLen
	for i := 0; i < qd; i++ {
		name, n, err := readName(b, off)
		if err != nil {
			return Response{}, err
		}
		off = n
		if off+4 > len(b) {
			return Response{}, fmt.Errorf("%w: truncated question", ErrMalformed)
		}
		if i == 0 {
			r.QName = name
			r.QType = binary.BigEndian.Uint16(b[off:])
			r.QClass = binary.BigEndian.Uint16(b[off+2:])
		}
		off += 4
	}
	var err error
	if r.Answers, off, err = readRRs(b, off, an); err != nil {
		return Response{}, err
	}
	if r.Authority, _, err = readRRs(b, off, ns); err != nil {
		return Response{}, err
	}
	return r, nil
}

func readRRs(b []byte, off, count int) ([]RR, int, error) {
	var rrs []RR
	for i := 0; i < count; i++ {
		name, n, err := readName(b, off)
		if err != nil {
			return nil, 0, err
		}
		off = n
		if off+10 > len(b) {
			return nil, 0, fmt.Errorf("%w: truncated record header", ErrMalformed)
		}
		rr := RR{
			Name:  name,
			Type:  binary.BigEndian.Uint16(b[off:]),
			Class: binary.BigEndian.Uint16(b[off+2:]),
			TTL:   binary.BigEndian.Uint32(b[off+4:]),
		}
		rdlen := int(binary.BigEndian.Uint16(b[off+8:]))
		off += 10
		if off+rdlen > len(b) {
			return nil, 0, fmt.Errorf("%w: truncated rdata", ErrMalformed)
		}
		off += rdlen
		rrs = append(rrs, rr)
	}
	return rrs, off, nil
}

// readName decodes the name at off and returns it with the offset just past
// the name in the original (uncompressed) position.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	next := -1 // offset after the first pointer, once one is followed
	pos := off
	pointers := 0
	total := 1 // terminating root byte
	for {
		if pos >= len(b) {
			return "", 0, fmt.Errorf("%w: name runs past message", ErrMalformed)
		}
		c := int(b[pos])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				if next < 0 {
					next = pos + 1
				}
				if sb.Len() == 0 {
					return ".", next, nil
				}
				return strings.ToLower(sb.String()), next, nil
			}
			if pos+1+c > len(b) {
				return "", 0, fmt.Errorf("%w: label runs past message", ErrMalformed)
			}
			total += c + 1
			if total > maxNameLen {
				return "", 0, fmt.Errorf("%w: name too long", ErrMalformed)
			}
			sb.Write(b[pos+1 : pos+1+c])
			sb.WriteByte('.')
			pos += 1 + c
		case 0xc0:
			if pos+2 > len(b) {
				return "", 0, fmt.Errorf("%w: truncated pointer", ErrMalformed)
			}
			pointers++
			if pointers > maxPointers {
				return "", 0, fmt.Errorf("%w: compression loop", ErrMalformed)
			}
			if next < 0 {
				next = pos + 2
			}
			pos = (c&0x3f)<<8 | int(b[pos+1])
		default:
			return "", 0, fmt.Errorf("%w: reserved label type", ErrMalformed)
		}
	}
}

// HasType reports whether any record in rrs has type t.
func HasType(rrs []RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Type == t {
			return true
		}
	}
	return false
}

// Exchange sends one query to addr over UDP and returns the first response
// that matches the query ID and question. Mismatching or unparsable datagrams
// are ignored until ctx expires. The ID comes from crypto/rand.
func Exchange(ctx context.Context, addr, name string, qtype, qclass uint16) (Response, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return Response{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	q, err := BuildQuery(id, name, qtype, qclass)
	if err != nil {
		return Response{}, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(q); err != nil {
		return Response{}, err
	}
	want := normalize(name)
	buf := make([]byte, maxDatagram)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return Response{}, ctx.Err()
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				// The socket deadline can fire just before ctx notices.
				return Response{}, context.DeadlineExceeded
			}
			return Response{}, err
		}
		r, perr := Parse(buf[:n])
		if perr != nil || !r.QR || r.ID != id ||
			r.QName != want || r.QType != qtype || r.QClass != qclass {
			continue
		}
		return r, nil
	}
}
