package xrayctl

import (
	"sync/atomic"
	"time"
)

// The failover loop and adaptive routing both check the live tunnel through
// the same SOCKS inbound with the same settings, from separate goroutines that
// know nothing of each other. The one that checks more often leaves its result
// here, so the other need not open a connection of its own for it.

type liveResult struct {
	at    time.Time
	err   error
	taken atomic.Bool // see TakeLiveProbe
}

var liveProbe atomic.Pointer[liveResult]

// NoteLiveProbe records the result of a check of the production instance.
func NoteLiveProbe(err error) { liveProbe.Store(&liveResult{at: time.Now(), err: err}) }

// ForgetLiveProbe drops it: production is being switched to another server,
// and the result was about the one before.
func ForgetLiveProbe() { liveProbe.Store(nil) }

// RecentLiveProbe returns the last result if it is younger than maxAge.
func RecentLiveProbe(maxAge time.Duration) (err error, ok bool) {
	r := liveProbe.Load()
	if r == nil || time.Since(r.at) >= maxAge {
		return nil, false
	}
	return r.err, true
}

// TakeLiveProbe is RecentLiveProbe for the one who counts failures: it gives a
// result once, and with the time the check was made at -- the result is that
// old, not as old as the moment it was asked for.
//
// Once, because two failures in a row are what adaptive routing takes its
// rules out on, and they have to be two checks. maxAge under the asker's own
// interval was to see to that, and does while the asker is on time: held up
// for three seconds, it found the result of the check before still young
// enough at its next turn, and one failure was two.
func TakeLiveProbe(maxAge time.Duration) (at time.Time, err error, ok bool) {
	r := liveProbe.Load()
	if r == nil || time.Since(r.at) >= maxAge || !r.taken.CompareAndSwap(false, true) {
		return time.Time{}, nil, false
	}
	return r.at, r.err, true
}
