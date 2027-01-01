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
	at  time.Time
	err error
}

var liveProbe atomic.Pointer[liveResult]

// NoteLiveProbe records the result of a check of the production instance.
func NoteLiveProbe(err error) { liveProbe.Store(&liveResult{at: time.Now(), err: err}) }

// ForgetLiveProbe drops it: production is being switched to another server,
// and the result was about the one before.
func ForgetLiveProbe() { liveProbe.Store(nil) }

// RecentLiveProbe returns the last result if it is younger than maxAge.
func RecentLiveProbe(maxAge time.Duration) (err error, ok bool) {
	_, err, ok = RecentLiveProbeAt(maxAge)
	return err, ok
}

// RecentLiveProbeAt is RecentLiveProbe with the time the check was made at, for
// a caller that keeps the result for later: it is that old, not as old as the
// moment it was asked for.
func RecentLiveProbeAt(maxAge time.Duration) (at time.Time, err error, ok bool) {
	r := liveProbe.Load()
	if r == nil || time.Since(r.at) >= maxAge {
		return time.Time{}, nil, false
	}
	return r.at, r.err, true
}
