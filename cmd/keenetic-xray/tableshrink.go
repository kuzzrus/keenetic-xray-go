package main

import "sync/atomic"

// shrinkGuard keeps a table of ranges from being replaced by a part of
// itself. Both lists come from files on GitHub that somebody's script
// regenerates: a run that went wrong publishes a list that still parses, and
// one entry used to be enough for it to be taken. For the known ranges that
// is blocks no longer widened; for the Russian ranges it is every Russian
// site open to being sent abroad.
//
// A list under half the size of the one in use is refused, once. If the next
// refresh brings the very same list again, that is what the list is now.
type shrinkGuard struct {
	refused atomic.Int64 // the size that was refused last, 0 for none
}

// refuses reports whether a table of now entries should be kept from replacing
// one of prev.
func (g *shrinkGuard) refuses(prev, now int) bool {
	if prev <= 0 || now >= prev/2 {
		g.refused.Store(0)
		return false
	}
	if g.refused.Swap(int64(now)) == int64(now) {
		g.refused.Store(0)
		return false
	}
	return true
}

var knownRangesShrink, georangesShrink shrinkGuard
