package hoststate

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// statLine builds a /proc/<pid>/stat line with starttime in field 22.
func statLine(pid, comm string, start string) string {
	// fields 3..21 are 19 values, then starttime.
	return pid + " (" + comm + ") S 1 1 1 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 5 0 " + start + " 1000 100 18446744073709551615\n"
}

func fixture(t *testing.T) *Host {
	root := t.TempDir()
	write(t, root, "proc/sys/kernel/random/boot_id", "abc-123\n")
	write(t, root, "proc/10/comm", "tailscaled\n")
	write(t, root, "proc/10/cmdline", "/usr/sbin/tailscaled\x00--state=x\x00")
	write(t, root, "proc/20/comm", "xray\n")
	write(t, root, "proc/20/cmdline", "/usr/bin/xray\x00run\x00-c\x00/etc/xray/config.json\x00")
	write(t, root, "proc/20/stat", statLine("20", "xray", "123456"))
	write(t, root, "proc/21/comm", "xray\n")
	write(t, root, "proc/21/cmdline", "/usr/bin/xray\x00run\x00-c\x00/etc/xray/other.json\x00")
	write(t, root, "proc/21/stat", statLine("21", "xray", "999"))
	write(t, root, "proc/self/comm", "x\n")
	write(t, root, "sys/class/net/tailscale0/flags", "0x1091\n")
	write(t, root, "sys/class/net/tailscale0/operstate", "unknown\n")
	write(t, root, "sys/class/net/wan/flags", "0x1002\n")
	write(t, root, "sys/class/net/br/flags", "0x1003\n")
	write(t, root, "sys/class/net/br/operstate", "down\n")
	return &Host{Root: root, XrayConfig: "/etc/xray/config.json"}
}

func TestProcAndIface(t *testing.T) {
	h := fixture(t)
	for comm, want := range map[string]bool{"tailscaled": true, "xray": true, "dropbear": false} {
		if got, err := h.ProcAlive(comm); err != nil || got != want {
			t.Errorf("ProcAlive(%s)=%v,%v want %v", comm, got, err, want)
		}
	}
	for name, want := range map[string]bool{"tailscale0": true, "wan": false, "br": false, "nope": false} {
		if got, err := h.IfaceUp(name); err != nil || got != want {
			t.Errorf("IfaceUp(%s)=%v,%v want %v", name, got, err, want)
		}
	}
	if _, err := h.IfaceUp("../x"); err == nil {
		t.Error("path traversal name accepted")
	}
	if id, err := h.BootID(); err != nil || id != "abc-123" {
		t.Errorf("BootID=%q,%v", id, err)
	}
}

func TestXrayGen(t *testing.T) {
	h := fixture(t)
	g, err := h.XrayGen()
	if err != nil || g != "20:123456" {
		t.Fatalf("XrayGen=%q,%v", g, err)
	}
	// Pid reuse: same pid, new starttime = new generation.
	write(t, h.Root, "proc/20/stat", statLine("20", "xray", "777000"))
	if g2, _ := h.XrayGen(); g2 != "20:777000" || g2 == g {
		t.Errorf("pid reuse gen = %q", g2)
	}
	h.XrayConfig = "/etc/xray/missing.json"
	if _, err := h.XrayGen(); err == nil {
		t.Error("expected not-found error")
	}
}

func TestParseStatStart(t *testing.T) {
	// comm with spaces and parentheses must not shift the fields.
	v, err := ParseStatStart(statLine("5", "a) S 1 (b", "4242"))
	if err != nil || v != 4242 {
		t.Fatalf("got %d,%v", v, err)
	}
	for _, bad := range []string{"", "1 (x S 1", "1 (x) S 1 2"} {
		if _, err := ParseStatStart(bad); err == nil {
			t.Errorf("ParseStatStart(%q) accepted", bad)
		}
	}
}

const tcp4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:C350 0100007F:0440 01 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 20 4 30 10 -1
   1: 0100007F:C351 0100007F:0440 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 20 4 30 10 -1
   2: 0100007F:C352 0100007F:0440 06 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 20 4 30 10 -1
   3: 0100007F:C353 0200007F:0440 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 20 4 30 10 -1
   4: 0100007F:0440 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 20 4 30 10 -1
`

const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100007F:C360 0000000000000000FFFF00000100007F:0440 01 00000000:00000000 00:00000000 00000000     0        0 9 1 0000000000000000 20 4 30 10 -1
   1: 00000000000000000000000001000000:C361 00000000000000000000000001000000:0440 01 00000000:00000000 00:00000000 00000000     0        0 9 1 0000000000000000 20 4 30 10 -1
`

func TestEstablishedTo(t *testing.T) {
	h := fixture(t)
	write(t, h.Root, "proc/net/tcp", tcp4)
	write(t, h.Root, "proc/net/tcp6", tcp6)
	a := netip.MustParseAddrPort("127.0.0.1:1088")
	// tcp: 2 established rows to 127.0.0.1:1088; tcp6: 1 mapped match.
	if n, err := h.EstablishedTo(a); err != nil || n != 3 {
		t.Errorf("EstablishedTo(v4)=%d,%v want 3", n, err)
	}
	if n, _ := h.EstablishedTo(netip.MustParseAddrPort("[::1]:1088")); n != 1 {
		t.Errorf("EstablishedTo(::1)=%d want 1", n)
	}
	if n, _ := h.EstablishedTo(netip.MustParseAddrPort("127.0.0.1:9")); n != 0 {
		t.Errorf("EstablishedTo(other)=%d", n)
	}
	if _, err := CountEstablished([]byte("hdr\n 0: zz:1 yy:2 01\n"), a); err == nil {
		t.Error("malformed row accepted")
	}
	if _, err := (&Host{Root: t.TempDir()}).EstablishedTo(a); err == nil {
		t.Error("missing /proc/net/tcp must error")
	}
}
