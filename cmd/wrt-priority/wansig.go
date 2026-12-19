package main

import (
	"net"
	"os"
	"sort"
	"strings"
)

// wanSignature returns a fingerprint of the WAN device's addresses and the
// main-table IPv4 default routes (/proc/net/route). It is "" when the device
// is missing or nothing can be read, so a missing device is not a change.
func wanSignature(dev string) string {
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	return wanFingerprint(addrs, readProcRoute())
}

func readProcRoute() string {
	b, _ := os.ReadFile("/proc/net/route")
	return string(b)
}

func wanFingerprint(addrs []net.Addr, procRoute string) string {
	as := make([]string, 0, len(addrs))
	for _, a := range addrs {
		as = append(as, a.String())
	}
	sort.Strings(as)
	return "addr=" + strings.Join(as, ",") + " route=" + strings.Join(defaultRoutes(procRoute), ",")
}

// defaultRoutes extracts "iface/gateway" of every default route (destination
// and mask 0) from /proc/net/route text. The file lists the main table.
func defaultRoutes(procRoute string) []string {
	var out []string
	for i, line := range strings.Split(procRoute, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		out = append(out, f[0]+"/"+f[2])
	}
	sort.Strings(out)
	return out
}
