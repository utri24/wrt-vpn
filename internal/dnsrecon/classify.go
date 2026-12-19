package dnsrecon

// State is the classification of one reconciliation round.
type State string

const (
	StateOK           State = "ok"
	StateDown         State = "down"
	StateUnresponsive State = "unresponsive"
	StateUnverified   State = "unverified"
	StateMismatch     State = "mismatch"
)

// Observation is the evidence collected in one round.
type Observation struct {
	ProcessPresent      bool
	PIDBefore, PIDAfter int
	LocalDNSOK          bool // dnsmasq answered the control query (any RCode)
	LocalTimeout        bool // the control query provably timed out
	Dump                Dump
	DumpErr             error
	Expected            []string
}

// Classify maps an observation to a State. Weak evidence never yields ok:
// a PID change across the signal or any dump error is unverified.
func Classify(o Observation) State {
	switch {
	case !o.ProcessPresent:
		return StateDown
	case o.LocalTimeout:
		return StateUnresponsive
	case !o.LocalDNSOK:
		return StateUnverified // socket or build error: no proof either way
	case o.PIDBefore != o.PIDAfter || o.DumpErr != nil:
		return StateUnverified
	}
	extra, missing := compareSets(o)
	switch {
	case extra:
		return StateMismatch // positive evidence: dnsmasq loaded an address it should not have
	case missing:
		return StateUnverified // a strict subset may be a dump that lost its tail
	}
	return StateOK
}

// compareSets reports whether the dump holds an address outside the expected
// set and whether it lacks an expected one.
func compareSets(o Observation) (extra, missing bool) {
	want := make(map[string]struct{}, len(o.Expected))
	for _, e := range o.Expected {
		want[e] = struct{}{}
	}
	for k := range o.Dump.Servers {
		if _, ok := want[k]; !ok {
			extra = true
		}
	}
	for k := range want {
		if _, ok := o.Dump.Servers[k]; !ok {
			missing = true
		}
	}
	return extra, missing
}

// Usable reports whether o holds a complete dump of one live, responsive
// dnsmasq process whose PID did not change across the signal: the evidence
// from which the loaded set may be taken, whatever it holds.
func Usable(o Observation) bool {
	return o.ProcessPresent && !o.LocalTimeout && o.LocalDNSOK && o.PIDBefore == o.PIDAfter && o.DumpErr == nil
}
