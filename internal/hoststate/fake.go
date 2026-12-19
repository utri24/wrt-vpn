package hoststate

import (
	"net/netip"
	"sync"
)

// Fake is a settable host for tests of the controller. Safe for concurrent use.
type Fake struct {
	mu          sync.Mutex
	procs       map[string]bool
	ifaces      map[string]bool
	xrayGen     string
	xrayErr     error
	established map[netip.AddrPort]int
	bootID      string
}

// NewFake returns a Fake where tailscaled runs, tailscale0 is up and xray has
// generation "100:1".
func NewFake() *Fake {
	return &Fake{
		procs:       map[string]bool{"tailscaled": true},
		ifaces:      map[string]bool{"tailscale0": true},
		xrayGen:     "100:1",
		established: map[netip.AddrPort]int{},
		bootID:      "boot-test",
	}
}

// SetProc sets whether a process with comm is alive.
func (f *Fake) SetProc(comm string, alive bool) { f.mu.Lock(); f.procs[comm] = alive; f.mu.Unlock() }

// SetIface sets an interface's up state.
func (f *Fake) SetIface(name string, up bool) { f.mu.Lock(); f.ifaces[name] = up; f.mu.Unlock() }

// SetXrayGen sets the xray generation; err makes XrayGen fail.
func (f *Fake) SetXrayGen(gen string, err error) {
	f.mu.Lock()
	f.xrayGen, f.xrayErr = gen, err
	f.mu.Unlock()
}

// SetEstablished sets the flow count to addr.
func (f *Fake) SetEstablished(addr netip.AddrPort, n int) {
	f.mu.Lock()
	f.established[addr] = n
	f.mu.Unlock()
}

// ProcAlive implements the controller's HostState.
func (f *Fake) ProcAlive(comm string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.procs[comm], nil
}

// IfaceUp implements the controller's HostState.
func (f *Fake) IfaceUp(name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ifaces[name], nil
}

// XrayGen implements the controller's HostState.
func (f *Fake) XrayGen() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.xrayGen, f.xrayErr
}

// EstablishedTo implements the controller's HostState.
func (f *Fake) EstablishedTo(a netip.AddrPort) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.established[a], nil
}

// BootID implements the controller's HostState.
func (f *Fake) BootID() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bootID, nil
}
