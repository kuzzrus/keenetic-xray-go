package classifier

import "time"

// neverExpires is the "ttl 0 = never expire" sentinel -- upstream uses
// 0x7fffffff as a time_t; this just needs to be further out than any
// real TTL this package uses, not an exact analog.
var neverExpires = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// ttlSet is a set of addresses with per-entry expiry -- the Go
// equivalent of upstream's state_set (src/state.c), a map instead of a
// growable C array since Go has one built in.
type ttlSet map[string]time.Time

func (s ttlSet) has(addr string, now time.Time) bool {
	exp, ok := s[addr]
	return ok && exp.After(now)
}

// at returns the entry's expiry, or the zero Time if absent or expired.
func (s ttlSet) at(addr string, now time.Time) time.Time {
	if exp, ok := s[addr]; ok && exp.After(now) {
		return exp
	}
	return time.Time{}
}

// add upserts addr with a fresh expiry ttl out from now (ttl<=0 = never
// expires). This is upstream's state_add with refresh=0 -- its only
// other mode, refresh=1 ("touch an existing entry's TTL, do nothing if
// absent"), has no caller this port needs.
func (s ttlSet) add(addr string, now time.Time, ttl time.Duration) {
	if ttl <= 0 {
		s[addr] = neverExpires
		return
	}
	s[addr] = now.Add(ttl)
}

func (s ttlSet) remove(addr string) { delete(s, addr) }

// expire drops every entry whose TTL has passed and returns what it dropped.
// Reads (has/at) already treat an expired entry as absent on their own, so
// this is only about not letting idle sets grow forever between real hits --
// call it periodically, not on every read.
func (s ttlSet) expire(now time.Time) (gone []string) {
	for addr, exp := range s {
		if !exp.After(now) {
			delete(s, addr)
			gone = append(gone, addr)
		}
	}
	return gone
}

// State holds the two-tier (test/ok) classification state plus the
// watch/cooldown supporting sets, per protocol -- mirrors upstream's
// susanin_state (src/state.h) one-for-one. Index 0 = tcp, 1 = udp, same
// as upstream's st_test(st,udp)-style macros; use protoIndex to compute
// it from a Flow.
//
// Blocks has no upstream equivalent: CIDR blocks (string form, e.g.
// "31.13.72.0/24") that ClrBlockPromote has redirected wholesale, kept
// separately from Test/OK/Watch/Cooldown (which are always single
// addresses) purely so a block already promoted and not yet due for
// re-justification isn't re-emitted as a new Action on every tick.
type State struct {
	Test, OK, Watch, Cooldown [2]ttlSet
	Blocks                    [2]ttlSet

	// OKSince tracks when each OK-tier entry first arrived there (AR-05),
	// separately from ttlSet's own per-entry expiry -- see judgeOK's own
	// doc comment for what this backs. Not persisted across a restart,
	// for the same "not worth the complexity" reason persist.go already
	// gives for Watch/Blocks: the cap this supports is measured in days,
	// so losing a few hours of it to an occasional restart doesn't
	// matter in practice, and an entry loaded from disk with no OKSince
	// yet just lazily backfills its own the first time judgeOK's refresh
	// path touches it.
	OKSince [2]map[string]time.Time

	// What the passes remember between two looks at conntrack: bookkeeping,
	// not classification. Never saved -- a restart costs a second look.
	looked  time.Time // the latest look
	resumed time.Time // the latest one that was the first, or the first in a while
	direct  directWatch
	tunnel  tunnelWatch
	doubts  map[string]doubt // by address, those on probation or lately so
	hasty   haste

	checks   map[string]check    // by address, those accused of something: see ClrCheck
	idle     map[site]pause      // these work, though connections to them may look stuck
	checking map[string]checkRun // by address, the checks under way

	names    map[string]KnownName // the sites that have proved to be blocked, see ClrNamed
	namesRev int                  // counts the changes to which ones there are
}

// NewState returns an empty, ready-to-use State.
func NewState() *State {
	s := &State{
		tunnel: tunnelWatch{waits: map[string]tunnelWait{}},
		doubts: map[string]doubt{},

		checks:   map[string]check{},
		idle:     map[site]pause{},
		checking: map[string]checkRun{},

		names: map[string]KnownName{},
	}
	for i := 0; i < 2; i++ {
		s.Test[i] = ttlSet{}
		s.OK[i] = ttlSet{}
		s.Watch[i] = ttlSet{}
		s.Cooldown[i] = ttlSet{}
		s.Blocks[i] = ttlSet{}
		s.OKSince[i] = map[string]time.Time{}
	}
	return s
}

func protoIndex(udp bool) int {
	if udp {
		return 1
	}
	return 0
}

// tierOf returns the tier that holds dst and the index it is under, "" when it
// is neither on probation nor confirmed. The index only records which protocol
// put it there: the redirect set has one entry per address, whatever tripped it.
func (s *State) tierOf(dst string, now time.Time) (i int, tier Tier) {
	for i := range s.Test {
		if s.Test[i].has(dst, now) {
			return i, TierProbation
		}
		if s.OK[i].has(dst, now) {
			return i, TierConfirmed
		}
	}
	return 0, ""
}

// drop forgets dst in every tier, and how it did in the tunnel. Cooldown stays:
// that one keeps an address out.
func (s *State) drop(dst string) {
	for i := range s.Test {
		s.Test[i].remove(dst)
		s.OK[i].remove(dst)
		s.Watch[i].remove(dst)
		delete(s.OKSince[i], dst)
	}
	delete(s.tunnel.waits, dst)
	delete(s.doubts, dst)
}

// DropMissing forgets the addresses that are supposed to be in the redirect set
// and are not among members, what it really holds. Somebody else has taken them
// out, and as long as they counted as redirected nothing would put them back.
func (s *State) DropMissing(members []string) (gone []string) {
	in := make(map[string]bool, len(members))
	for _, m := range members {
		in[m] = true
	}
	for i := range s.Test {
		for _, set := range []ttlSet{s.Test[i], s.OK[i], s.Blocks[i]} {
			for addr := range set {
				if !in[addr] {
					s.ForgetRedirect(addr)
					gone = append(gone, addr)
				}
			}
		}
	}
	return gone
}

// ForgetRedirect allows classification to retry a missing or failed ipset
// entry. A promoted network has its own suppression timer in Blocks.
func (s *State) ForgetRedirect(addr string) {
	s.drop(addr)
	delete(s.Blocks[0], addr)
	delete(s.Blocks[1], addr)
	delete(s.checks, addr)
	delete(s.checking, addr)
}

// Lapsed is one entry State.Expire dropped because its TTL ran out with
// nothing having moved or removed it first. Tier is where it sat: for
// TierProbation that is the interesting case -- a provisional redirect that
// got no verdict, neither confirmed nor failed.
type Lapsed struct {
	Addr string // an address, or the CIDR of a promoted block
	UDP  bool
	Tier Tier
	// InDoubt is set on a probation that did get an answer through the tunnel,
	// but one that proved too little to confirm it: see State.doubted.
	InDoubt bool
}

// Expire prunes every expired entry across all 10 sets. Cheap to call
// periodically (e.g. once per JUDGE pass, which already runs on a
// short interval) -- reads are always correct without it, this is only
// about bounding memory for state nothing has touched in a while. It
// reports the Test, OK and Blocks entries it dropped (Watch and Cooldown
// are bookkeeping, never in the redirect set) so the caller can tell a
// probation that lapsed from one that was judged.
func (s *State) Expire(now time.Time) []Lapsed {
	var gone []Lapsed
	for i := 0; i < 2; i++ {
		udp := i == 1
		for _, addr := range s.Test[i].expire(now) {
			tier := TierProbation
			if s.doubts[addr].unused {
				tier = TierNamed
			}
			gone = append(gone, Lapsed{Addr: addr, UDP: udp, Tier: tier, InDoubt: s.doubts[addr].answered()})
		}
		for _, addr := range s.OK[i].expire(now) {
			gone = append(gone, Lapsed{Addr: addr, UDP: udp, Tier: TierConfirmed})
		}
		for _, addr := range s.Blocks[i].expire(now) {
			gone = append(gone, Lapsed{Addr: addr, UDP: udp, Tier: TierBlock})
		}
		s.Watch[i].expire(now)
		s.Cooldown[i].expire(now)
		for addr := range s.OKSince[i] {
			if !s.OK[i].has(addr, now) {
				delete(s.OKSince[i], addr)
			}
		}
	}
	for dst, d := range s.doubts {
		if _, tier := s.tierOf(dst, now); tier == "" && now.Sub(d.helped) > secondTry {
			delete(s.doubts, dst)
		}
	}
	for dst, c := range s.checks {
		if _, tier := s.tierOf(dst, now); tier == "" && now.Sub(c.cleared) > clearedFor {
			delete(s.checks, dst)
		}
	}
	for at, p := range s.idle {
		// Not as soon as it is over: the next one depends on how many there were.
		if now.Sub(p.until) > pauseWorks[0] {
			delete(s.idle, at)
		}
	}
	return gone
}
