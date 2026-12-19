package sysmem

import "os"

// Observer is the production memory source: meminfo, a /proc scan and the
// kernel log, behind the three calls the controller makes.
type Observer struct {
	MeminfoPath string // default /proc/meminfo
	Procs       ProcScanner
	Kmsg        *KmsgOOM // nil: OOM kills are not observed
}

// NewObserver builds the router observer. stateDir keeps the persisted kmsg
// cursor; self is this process's pid.
func NewObserver(stateDir string, self int) *Observer {
	o := &Observer{Procs: ProcScanner{Self: self}}
	o.Kmsg = &KmsgOOM{
		Open:      func() (RecordReader, error) { return OpenDevKmsg("/dev/kmsg") },
		StatePath: stateDir + "/kmsg.seq",
	}
	return o
}

// Meminfo reads the system memory totals.
func (o *Observer) Meminfo() (Meminfo, error) {
	p := o.MeminfoPath
	if p == "" {
		p = "/proc/meminfo"
	}
	f, err := os.Open(p)
	if err != nil {
		return Meminfo{}, err
	}
	defer f.Close()
	return ReadMeminfo(f)
}

// ProcList returns the watched processes.
func (o *Observer) ProcList() ([]Proc, error) { return o.Procs.Scan() }

// OOMKills returns the kills logged since the last call.
func (o *Observer) OOMKills() ([]OOMKill, error) {
	if o.Kmsg == nil {
		return nil, nil
	}
	return o.Kmsg.Poll()
}
