package botcontrol

import (
	"context"
	"maps"
	"slices"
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
	online  map[string]bool // routerID -> last known online state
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

	w.begin(threshold)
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

// begin takes over from the previous process of the server: which routers were
// online when that one stopped, which may be a while ago. That is no news now, but
// those have had nothing to poll since, so they get the threshold once more from
// here on: long enough to be back unnoticed, and one that does not come back is
// reported.
func (w *OfflineWatcher) begin(threshold time.Duration) {
	w.started = time.Now()
	w.online = map[string]bool{}
	stopped := w.Store.LoadedAt()
	if stopped.IsZero() {
		stopped = w.started
	}
	for id, last := range w.Store.seenAt(stopped) {
		w.online[id] = stopped.Sub(last) < threshold
	}
}

func (w *OfflineWatcher) scan(threshold time.Duration) {
	now := time.Now()
	seen := w.Store.seenAt(now)
	for _, id := range slices.Sorted(maps.Keys(seen)) {
		prev, known := w.online[id]
		last := seen[id]
		if prev && last.Before(w.started) {
			last = w.started
		}
		up := now.Sub(last) < threshold
		w.online[id] = up
		if known && prev != up && w.Notify != nil {
			w.Notify(id, up)
		}
	}

	// Drop state for routers removed from the registry so a re-add
	// starts fresh.
	maps.DeleteFunc(w.online, func(id string, _ bool) bool { return seen[id].IsZero() })
}
