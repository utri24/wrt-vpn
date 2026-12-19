package dnswire

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBuildQueryLayout(t *testing.T) {
	b, err := BuildQuery(0xabcd, "Example.com", TypeA, ClassINET)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if !bytes.Equal(b, want) {
		t.Fatalf("got %x want %x", b, want)
	}
}

func TestBuildQueryNames(t *testing.T) {
	long63 := strings.Repeat("a", 63)
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"root", ".", true},
		{"trailing dot", "example.com.", true},
		{"label 63", long63 + ".com", true},
		{"label 64", long63 + "a.com", false},
		{"empty", "", false},
		{"empty label", "a..b", false},
		{"leading dot", ".a", false},
		{"total 255", strings.Join([]string{long63, long63, long63, strings.Repeat("a", 61)}, "."), true},
		{"total 256", strings.Join([]string{long63, long63, long63, strings.Repeat("a", 62)}, "."), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildQuery(1, tc.in, TypeA, ClassINET)
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestBuildQueryRoot(t *testing.T) {
	b, err := BuildQuery(1, ".", TypeSOA, ClassINET)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 12+1+4 || b[12] != 0 {
		t.Fatalf("bad root query %x", b)
	}
}

// reply builds a response to query q with the given answer and authority RRs
// (each already encoded) and rcode.
func reply(q []byte, rcode int, tc bool, an, ns [][]byte) []byte {
	r := append([]byte{}, q...)
	flags := uint16(0x8180) | uint16(rcode)
	if tc {
		flags |= 0x0200
	}
	binary.BigEndian.PutUint16(r[2:], flags)
	binary.BigEndian.PutUint16(r[6:], uint16(len(an)))
	binary.BigEndian.PutUint16(r[8:], uint16(len(ns)))
	for _, x := range an {
		r = append(r, x...)
	}
	for _, x := range ns {
		r = append(r, x...)
	}
	return r
}

// rrPtr encodes an RR whose owner is a pointer to offset 12 (the question).
func rrPtr(typ uint16, ttl uint32, rdata []byte) []byte {
	b := []byte{0xc0, 12}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, ClassINET)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func TestParseAnswerAndAuthority(t *testing.T) {
	q, _ := BuildQuery(7, "Example.COM", TypeA, ClassINET)
	msg := reply(q, 0, false,
		[][]byte{rrPtr(TypeA, 300, []byte{1, 2, 3, 4})},
		[][]byte{rrPtr(TypeSOA, 60, []byte{0, 0})})
	r, err := Parse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != 7 || !r.QR || r.TC || r.RCode != 0 {
		t.Fatalf("header %+v", r)
	}
	if r.QName != "example.com." || r.QType != TypeA || r.QClass != ClassINET {
		t.Fatalf("question %+v", r)
	}
	if len(r.Answers) != 1 || r.Answers[0] != (RR{"example.com.", TypeA, ClassINET, 300}) {
		t.Fatalf("answers %+v", r.Answers)
	}
	if !HasType(r.Answers, TypeA) || HasType(r.Answers, TypeSOA) || !HasType(r.Authority, TypeSOA) {
		t.Fatal("HasType")
	}
}

func TestParseRCodeAndTC(t *testing.T) {
	q, _ := BuildQuery(7, "nx.example", TypeA, ClassINET)
	r, err := Parse(reply(q, 3, true, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.RCode != 3 || !r.TC {
		t.Fatalf("%+v", r)
	}
}

func TestParseRootQuestion(t *testing.T) {
	q, _ := BuildQuery(1, ".", TypeSOA, ClassINET)
	r, err := Parse(reply(q, 0, false, nil, nil))
	if err != nil || r.QName != "." {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestParseMalformed(t *testing.T) {
	q, _ := BuildQuery(7, "example.com", TypeA, ClassINET)
	good := reply(q, 0, false, [][]byte{rrPtr(TypeA, 1, []byte{1, 2, 3, 4})}, nil)
	loop := append([]byte{}, q[:12]...)
	loop = append(loop, 0xc0, 12, 0, 1, 0, 1) // pointer to itself
	fwdLoop := append([]byte{}, q[:12]...)
	fwdLoop = append(fwdLoop, 0xc0, 14, 0xc0, 12, 0, 1, 0, 1)
	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"short header", good[:11]},
		{"truncated question", good[:len(q)-2]},
		{"truncated rr header", good[:len(q)+4]},
		{"truncated rdata", good[:len(good)-1]},
		{"self pointer loop", loop},
		{"two pointer loop", fwdLoop},
		{"reserved label bits", append(append([]byte{}, q[:12]...), 0x80, 0, 0, 1, 0, 1)},
		{"label past end", append(append([]byte{}, q[:12]...), 60, 'a')},
		{"pointer truncated", append(append([]byte{}, q[:12]...), 0xc0)},
		{"pointer out of range", append(append([]byte{}, q[:12]...), 0xff, 0xff, 0, 1, 0, 1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.in); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestParseNameTooLong(t *testing.T) {
	b := append([]byte{}, make([]byte, 12)...)
	b[5] = 1
	for i := 0; i < 5; i++ {
		b = append(b, 63)
		b = append(b, bytes.Repeat([]byte{'a'}, 63)...)
	}
	b = append(b, 0, 0, 1, 0, 1)
	if _, err := Parse(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err=%v", err)
	}
}

func FuzzParse(f *testing.F) {
	q, _ := BuildQuery(7, "example.com", TypeA, ClassINET)
	f.Add(q)
	f.Add(reply(q, 0, false, [][]byte{rrPtr(TypeA, 1, []byte{1, 2, 3, 4})}, [][]byte{rrPtr(TypeSOA, 1, nil)}))
	f.Add(append(append([]byte{}, q[:12]...), 0xc0, 12, 0, 1, 0, 1))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xff}, 40))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Parse(b)
		if err == nil && r.QName != "" && !strings.HasSuffix(r.QName, ".") {
			t.Fatalf("name not fqdn: %q", r.QName)
		}
	})
}

// serve runs a UDP server on 127.0.0.1:0; handler gets each datagram and its
// source and writes any replies itself.
func serve(t *testing.T, handler func(pc net.PacketConn, from net.Addr, q []byte)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback UDP: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			handler(pc, from, append([]byte{}, buf[:n]...))
		}
	}()
	return pc.LocalAddr().String()
}

func ctx500(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

func TestExchangeSuccess(t *testing.T) {
	addr := serve(t, func(pc net.PacketConn, from net.Addr, q []byte) {
		pc.WriteTo(reply(q, 0, false, [][]byte{rrPtr(TypeA, 5, []byte{9, 9, 9, 9})}, nil), from)
	})
	r, err := Exchange(ctx500(t), addr, "example.com", TypeA, ClassINET)
	if err != nil {
		t.Fatal(err)
	}
	if !HasType(r.Answers, TypeA) || r.QName != "example.com." {
		t.Fatalf("%+v", r)
	}
}

func TestExchangeIgnoresMismatchedDatagrams(t *testing.T) {
	addr := serve(t, func(pc net.PacketConn, from net.Addr, q []byte) {
		wrongID := reply(q, 0, false, nil, nil)
		wrongID[0] ^= 0xff
		pc.WriteTo(wrongID, from)
		other, _ := BuildQuery(binary.BigEndian.Uint16(q), "other.example", TypeA, ClassINET)
		pc.WriteTo(reply(other, 0, false, nil, nil), from)
		pc.WriteTo([]byte{1, 2, 3}, from)
		notResp := append([]byte{}, q...) // QR=0
		pc.WriteTo(notResp, from)
		pc.WriteTo(reply(q, 0, false, [][]byte{rrPtr(TypeA, 1, []byte{1, 1, 1, 1})}, nil), from)
	})
	r, err := Exchange(ctx500(t), addr, "example.com", TypeA, ClassINET)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Answers) != 1 {
		t.Fatalf("got the decoy: %+v", r)
	}
}

func TestExchangeOnlyBadDatagramsTimesOut(t *testing.T) {
	addr := serve(t, func(pc net.PacketConn, from net.Addr, q []byte) {
		bad := reply(q, 0, false, nil, nil)
		bad[0] ^= 0xff
		pc.WriteTo(bad, from)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := Exchange(ctx, addr, "example.com", TypeA, ClassINET)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v", err)
	}
}

func TestExchangeContextCancel(t *testing.T) {
	addr := serve(t, func(net.PacketConn, net.Addr, []byte) {})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := Exchange(ctx, addr, "example.com", TypeA, ClassINET)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestExchangeBadName(t *testing.T) {
	if _, err := Exchange(ctx500(t), "127.0.0.1:1", "a..b", TypeA, ClassINET); err == nil {
		t.Fatal("want error")
	}
}

func TestExchangeCHAOS(t *testing.T) {
	addr := serve(t, func(pc net.PacketConn, from net.Addr, q []byte) {
		r, _ := Parse(q)
		if r.QClass != ClassCHAOS {
			return
		}
		pc.WriteTo(reply(q, 0, false, nil, nil), from)
	})
	if _, err := Exchange(ctx500(t), addr, "version.bind", 16, ClassCHAOS); err != nil {
		t.Fatal(err)
	}
}

// ClassCHAOS is only needed by the version.bind exchange test.
const ClassCHAOS uint16 = 3
