package main

import "sync/atomic"

// shrinkGuard keeps a table of ranges from being replaced by a part of
// itself. Both lists come from files on GitHub that somebody's script
// regenerates: a run that went wrong publishes a list that still parses, and
// one entry used to be enough for it to be taken. For the known ranges that
// is blocks no longer widened; for the Russian ranges it is every Russian
// site open to being sent abroad.
//
// A list under half the size of the one in use is refused until
// shrinkSightings refreshes in a row have brought one that small -- three days,
// at a refresh a day. Then that is what the list is now, whatever was meant by
// it upstream. The count is the daemon's own and starts over with it -- and
// with an answer that has no ranges in it at all, which is upstream being
// broken and not a list that has become shorter, and with another table loaded
// from the cache, which is not the one the count was against. A fetch that
// failed has brought nothing and changes nothing.
//
// (The rule was "taken when the same size comes twice". Two different parts of
// the list that happened to be of one size passed for the list, and a list
// that really had become shorter, and went on changing by an entry a day,
// never did.)
type shrinkGuard struct {
	sightings atomic.Int64 // refreshes in a row that brought a list under half
}

// shrinkSightings is how many refreshes in a row have to bring a list under
// half before it is taken.
const shrinkSightings = 3

// shrunk reports whether a table of now entries is under half of one of prev.
func shrunk(prev, now int) bool { return prev > 0 && 2*now < prev }

// refuses reports whether a table of now entries should be kept from replacing
// one of prev.
func (g *shrinkGuard) refuses(prev, now int) bool {
	if !shrunk(prev, now) {
		g.reset()
		return false
	}
	if g.sightings.Add(1) >= shrinkSightings {
		g.reset()
		return false
	}
	return true
}

// reset starts the count over.
func (g *shrinkGuard) reset() { g.sightings.Store(0) }

var knownRangesShrink, georangesShrink shrinkGuard
