package commit

// Set is the tags one balancer's override MAY hold: the owner's answer to "may
// Xray be routing through tag X?" (I4: a path whose override may be in use keeps
// its lease), whatever the last read showed.
//
// Contract: once the balancer has been read successfully at least once, the set
// contains Xray's real override whenever that override is non-empty, under A1
// and A2, through any sequence of F1..F5 faults, lost results and generation
// changes. A restart wipes the real override; the set is then merely too big
// until a read shrinks it (after a restart Xray routes by its selector until the
// override is rewritten, so keeping the tags is the conservative choice).
//
// The set grows when a sync starts (MayWrite) and shrinks only on a read
// (Settle). It is a plain value: functions here never mutate their input.
type Set map[string]bool

// With returns s plus tag, a new set when s changes.
func (s Set) With(tag string) Set {
	if tag == "" || s[tag] {
		return s
	}
	n := make(Set, len(s)+1)
	for k := range s {
		n[k] = true
	}
	n[tag] = true
	return n
}

// MayWrite is called by the owner when it starts a sync for rq. The only tag a
// sync can ever write for net is rq.Want[net], and only when the net is
// managed, the want is non-empty and the generation has that outbound. From the
// moment a sync may write a tag the override may be that tag, whatever happens
// to the result (a lost reply, a failed read-back, a cancelled job).
func MayWrite(prev Set, rq Request, net string) Set {
	if !managed(rq, net) || rq.Writable == nil {
		return prev
	}
	if w := rq.Want[net]; w != "" && rq.Writable[w] {
		return prev.With(w)
	}
	return prev
}

// Settle is called by the owner when the result of the sync arrives; prev is
// what MayWrite returned for that sync. A nil res is a lost result (the job was
// cancelled): the writes may have landed. Rules, in this order:
//
//	a. res nil, GenChanged, or no fact for the net: prev unchanged.
//	b. the final fact is a Tag t (a read after every write of this sync): {t}.
//	c. else if Before[net] is a Tag t0 (known exactly before the write): {t0}
//	   plus the tag of every Write for the net.
//	d. else prev unchanged. A None read does NOT shrink the set: with no
//	   override Xray routes by its selector, which can pick the same path, so
//	   the lease stays until another tag is confirmed.
func Settle(prev Set, res *Result, net string) Set {
	if res == nil || res.GenChanged {
		return prev
	}
	f, ok := res.Facts[net]
	if !ok {
		return prev
	}
	if f.Kind == Tag {
		return Set{f.Tag: true}
	}
	if b := res.Before[net]; b.Kind == Tag {
		n := Set{b.Tag: true}
		for _, w := range res.Writes {
			if w.Net == net && w.Tag != "" {
				n[w.Tag] = true
			}
		}
		return n
	}
	return prev
}
