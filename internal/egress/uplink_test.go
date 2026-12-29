package egress

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

type ubusFake map[string]string // argument string -> stdout; absent: exit 4

func (f ubusFake) Exec(_ context.Context, name string, args ...string) ([]byte, int, error) {
	if name != "ubus" {
		return nil, -1, errors.New("unexpected")
	}
	out, ok := f[strings.Join(args, " ")]
	if !ok {
		return nil, 4, nil
	}
	return []byte(out), 0, nil
}

func TestUplink(t *testing.T) {
	const wan, list = "call network.interface.wan status", "list"
	const mwan = `call mwan3 status {"section":"interfaces"}`
	up := `{"up":true}`
	online := `{"interfaces":{"wan":{"status":"online"}}}`
	missing := filepath.Join(t.TempDir(), "mwan3")
	installed := t.TempDir() // anything that exists
	for name, tc := range map[string]struct {
		f    ubusFake
		bin  string
		want bool
	}{
		"up, no mwan3":         {ubusFake{wan: up, list: "network\nsystem"}, missing, true},
		"down":                 {ubusFake{wan: `{"up":false}`, list: "network"}, missing, false},
		"no interface":         {ubusFake{list: "network"}, missing, false},
		"bad answer":           {ubusFake{wan: "x", list: "network"}, missing, false},
		"no list":              {ubusFake{wan: up}, missing, false},
		"mwan3 online":         {ubusFake{wan: up, list: "mwan3\nnetwork", mwan: online}, installed, true},
		"mwan3 offline":        {ubusFake{wan: up, list: "mwan3", mwan: `{"interfaces":{"wan":{"status":"offline"}}}`}, installed, false},
		"mwan3 other iface":    {ubusFake{wan: up, list: "mwan3", mwan: `{"interfaces":{"wwan":{"status":"online"}}}`}, installed, false},
		"mwan3 no answer":      {ubusFake{wan: up, list: "mwan3"}, installed, false},
		"mwan3 without object": {ubusFake{wan: up, list: "network"}, installed, false},
	} {
		if got := (Uplink{Run: tc.f, Mwan3: tc.bin}).Up(t.Context(), "wan"); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
