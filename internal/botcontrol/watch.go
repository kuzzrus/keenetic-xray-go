package botcontrol

import (
	"context"
	"time"
)

// DefaultOfflineThreshold is how long a router that had been polling may
// go silent before OfflineWatcher calls it offline. Agents poll every
// ~5s (DefaultPollInterval); 90s is ~18 missed polls -- long enough not
// to flap on a transient network blip, short enough to be useful.
const DefaultOfflineThreshold = 90 * time.Second

// DefaultOfflineCheckInterval is how often OfflineWatcher re-checks.
const DefaultOfflineCheckInterval = 30 * time.Second

// routerOnline reports whether a router with this last poll time counts
// as online right now (polled within DefaultOfflineThreshold). A zero
// time -- never polled -- is not online.
func routerOnline(lastPollAt time.Time) bool {
	return !lastPollAt.IsZero() && time.Since(lastPollAt) < DefaultOfflineThreshold
}

// routerDot is the status glyph for a router list: green online, red
// silent, white never-connected.
func routerDot(lastPollAt time.Time) string {
	switch {
	case lastPollAt.IsZero():
		return "⚪"
	case routerOnline(lastPollAt):
		return "🟢"
	default:
		return "🔴"
	}
}

// OfflineWatcher watches a Store's registry and reports when a router
// that had been polling stops (and when it resumes). It only concerns
// itself with routers that have polled at least once -- a freshly
// registered router that has never connected is "not set up yet", not
// "offline", and never triggers a notification.
type OfflineWatcher struct {
	Store     *Store
	Threshold time.Duration // 0 -> DefaultOfflineThreshold
	Interval  time.Duration // 0 -> DefaultOfflineCheckInterval
	Notify    func(routerID string, online bool)

	started time.Time
}

// Run checks on a ticker until ctx is cancelled.
func (w *OfflineWatcher) Run(ctx context.Context) {
	threshold := w.Threshold
	if threshold <= 0 {
		threshold = DefaultOfflineThreshold
	}
	interval := w.Interval
	if interval <= 0 {
		interval = DefaultOfflineCheckInterval
	}

	w.started = time.Now()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.scan(threshold)
		}
	}
}

// scan compares with what has been reported so far, which the store keeps: a router
// that dies while the server itself is down or being restarted is reported by the
// next process, and one that was there all along is no news.
func (w *OfflineWatcher) scan(threshold time.Duration) {
	gone, back := w.Store.offlineChanges(time.Now(), w.started, threshold)
	if w.Notify == nil {
		return
	}
	for _, id := range gone {
		w.Notify(id, false)
	}
	for _, id := range back {
		w.Notify(id, true)
	}
}
