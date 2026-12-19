package sysmem

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultComms are the processes whose resident size is reported.
var DefaultComms = []string{"xray", "tailscaled"}

// Proc is one observed process.
type Proc struct {
	Name  string // xray, xray-ts, tailscaled, or the controller itself
	PID   int
	Comm  string
	RSSKB int64
}

// ProcScanner scans a /proc tree (Root, default /proc) once per Scan.
type ProcScanner struct {
	Root  string
	Comms []string // default DefaultComms
	Self  int      // pid reported under SelfName even when its comm is not listed; 0 = none
	// SelfName is the Name for Self (default "wrt-priority").
	SelfName string
}

// xrayTSMarker in an xray command line selects the thin tailscale-proxy
// instance (/etc/xray-ts/config.json); every other xray is the main one.
const xrayTSMarker = "/xray-ts/"

// Scan lists the matching processes, sorted by pid order of discovery
// (numerically ascending). A process that exits mid-scan is skipped.
func (s *ProcScanner) Scan() ([]Proc, error) {
	root := s.Root
	if root == "" {
		root = "/proc"
	}
	comms := s.Comms
	if comms == nil {
		comms = DefaultComms
	}
	want := make(map[string]bool, len(comms))
	for _, c := range comms {
		want[c] = true
	}
	d, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, err
	}
	var out []Proc
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil || pid <= 0 {
			continue
		}
		dir := filepath.Join(root, n)
		commB, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commB))
		isSelf := s.Self != 0 && pid == s.Self
		if !want[comm] && !isSelf {
			continue
		}
		rss, ok := vmRSS(filepath.Join(dir, "status"))
		if !ok {
			continue
		}
		name := comm
		switch {
		case isSelf:
			name = s.SelfName
			if name == "" {
				name = "wrt-priority"
			}
		case comm == "xray":
			if cl, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil &&
				bytes.Contains(cl, []byte(xrayTSMarker)) {
				name = "xray-ts"
			}
		}
		out = append(out, Proc{Name: name, PID: pid, Comm: comm, RSSKB: rss})
	}
	sortProcs(out)
	return out, nil
}

func sortProcs(p []Proc) {
	for i := 1; i < len(p); i++ {
		for j := i; j > 0 && p[j].PID < p[j-1].PID; j-- {
			p[j], p[j-1] = p[j-1], p[j]
		}
	}
}

func vmRSS(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			f := strings.Fields(rest)
			if len(f) == 0 {
				return 0, false
			}
			v, err := strconv.ParseInt(f[0], 10, 64)
			return v, err == nil
		}
	}
	return 0, true // kernel threads and zombies have no VmRSS
}
