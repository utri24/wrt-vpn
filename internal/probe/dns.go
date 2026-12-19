// Package probe holds curl-free helpers for the controller's probes: DNS
// packets for the UDP probe, Range generation, the curl argument builder and
// parsers for curl's write-out and the Cloudflare trace body.
package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	typeA   = 1
	typeTXT = 16
	classIN = 1
	classCH = 3
)

// BuildDNSQuery builds a standard recursive A/IN query.
func BuildDNSQuery(id uint16, name string) []byte {
	return buildQuery(id, name, typeA, classIN)
}

// BuildChaosTXTQuery builds a TXT/CH query, e.g. "whoami.cloudflare".
func BuildChaosTXTQuery(id uint16, name string) []byte {
	return buildQuery(id, name, typeTXT, classCH)
}

func buildQuery(id uint16, name string, qtype, qclass uint16) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				b = append(b, byte(i-start))
				b = append(b, name[start:i]...)
			}
			start = i + 1
		}
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, qclass)
	return b
}

func skipName(m []byte, p int) (int, error) {
	for {
		if p >= len(m) {
			return 0, errors.New("short name")
		}
		l := int(m[p])
		switch {
		case l == 0:
			return p + 1, nil
		case l&0xC0 == 0xC0:
			if p+2 > len(m) {
				return 0, errors.New("short name pointer")
			}
			return p + 2, nil
		default:
			p += 1 + l
		}
	}
}

type rr struct {
	typ   uint16
	rdata []byte
}

// parseResponse validates the header (id, QR, RCODE) and returns the answers.
func parseResponse(m []byte, id uint16) ([]rr, error) {
	if len(m) < 12 {
		return nil, errors.New("short dns")
	}
	if binary.BigEndian.Uint16(m) != id {
		return nil, errors.New("id mismatch")
	}
	if m[2]&0x80 == 0 {
		return nil, errors.New("not a response")
	}
	if rc := m[3] & 0xF; rc != 0 {
		return nil, fmt.Errorf("rcode %d", rc)
	}
	qd, an := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:]))
	p := 12
	var err error
	for i := 0; i < qd; i++ {
		if p, err = skipName(m, p); err != nil {
			return nil, err
		}
		p += 4
		if p > len(m) {
			return nil, errors.New("short question")
		}
	}
	var out []rr
	for i := 0; i < an; i++ {
		if p, err = skipName(m, p); err != nil {
			return out, err
		}
		if p+10 > len(m) {
			return out, errors.New("short rr")
		}
		typ, rdl := binary.BigEndian.Uint16(m[p:]), int(binary.BigEndian.Uint16(m[p+8:]))
		p += 10
		if p+rdl > len(m) {
			return out, errors.New("short rdata")
		}
		out = append(out, rr{typ, m[p : p+rdl]})
		p += rdl
	}
	return out, nil
}

// CountARecords validates id/RCODE and counts A answers.
func CountARecords(m []byte, id uint16) (int, error) {
	rrs, err := parseResponse(m, id)
	n := 0
	for _, r := range rrs {
		if r.typ == typeA && len(r.rdata) == 4 {
			n++
		}
	}
	return n, err
}

// ParseWhoami extracts the first TXT answer of a CHAOS whoami response (the
// resolver's egress IP as seen by Cloudflare), with the character-strings joined.
func ParseWhoami(m []byte, id uint16) (string, error) {
	rrs, err := parseResponse(m, id)
	if err != nil {
		return "", err
	}
	for _, r := range rrs {
		if r.typ != typeTXT {
			continue
		}
		var sb strings.Builder
		d := r.rdata
		for len(d) > 0 {
			l := int(d[0])
			if 1+l > len(d) {
				return "", errors.New("bad txt rdata")
			}
			sb.Write(d[1 : 1+l])
			d = d[1+l:]
		}
		return sb.String(), nil
	}
	return "", errors.New("no TXT answer")
}
