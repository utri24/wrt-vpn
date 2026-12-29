package egress

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/utri24/wrt-vpn/internal/probe"
)

// Uplink answers whether the wired uplink is up, from netifd and, where mwan3
// is installed, from mwan3. It only reads. Anything unknown is "no".
type Uplink struct {
	Run probe.Runner
	// Mwan3 is the path whose presence means mwan3 is installed (default
	// /usr/sbin/mwan3).
	Mwan3 string
}

func (u Uplink) ubus(ctx context.Context, args ...string) ([]byte, bool) {
	out, code, err := u.Run.Exec(ctx, "ubus", args...)
	return out, err == nil && code == 0
}

// Up reports that the netifd interface is up and, with mwan3, online.
func (u Uplink) Up(ctx context.Context, iface string) bool {
	out, ok := u.ubus(ctx, "call", "network.interface."+iface, "status")
	var st struct {
		Up bool `json:"up"`
	}
	if !ok || json.Unmarshal(out, &st) != nil || !st.Up {
		return false
	}
	objects, ok := u.ubus(ctx, "list")
	if !ok {
		return false
	}
	bin := u.Mwan3
	if bin == "" {
		bin = "/usr/sbin/mwan3"
	}
	if !slices.Contains(strings.Fields(string(objects)), "mwan3") {
		// Installed but without its ubus object: the state is unknown.
		_, err := os.Stat(bin)
		return errors.Is(err, fs.ErrNotExist)
	}
	out, ok = u.ubus(ctx, "call", "mwan3", "status", `{"section":"interfaces"}`)
	var m struct {
		Interfaces map[string]struct {
			Status string `json:"status"`
		} `json:"interfaces"`
	}
	return ok && json.Unmarshal(out, &m) == nil && m.Interfaces[iface].Status == "online"
}
