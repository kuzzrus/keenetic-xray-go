package botcontrol

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestRouterDot(t *testing.T) {
	if got := routerDot(time.Time{}); got != "⚪" {
		t.Errorf("never-polled dot = %q, want ⚪", got)
	}
	if got := routerDot(time.Now()); got != "🟢" {
		t.Errorf("fresh dot = %q, want 🟢", got)
	}
	if got := routerDot(time.Now().Add(-2 * DefaultOfflineThreshold)); got != "🔴" {
		t.Errorf("stale dot = %q, want 🔴", got)
	}
}

// watched is an OfflineWatcher over a store with one router, "r1", and what it has
// notified of so far, "r1 true" for a router that is back.
type watched struct {
	*OfflineWatcher
	said []string
}

const testThreshold = time.Minute

func watch(t *testing.T, store *Store) *watched {
	t.Helper()
	w := &watched{}
	w.OfflineWatcher = &OfflineWatcher{Store: store, Notify: func(id string, online bool) {
		w.said = append(w.said, fmt.Sprint(id, " ", online))
	}}
	w.started = time.Now()
	return w
}

func (w *watched) expect(t *testing.T, when string, want ...string) {
	t.Helper()
	w.scan(testThreshold)
	if !slices.Equal(w.said, want) {
		t.Fatalf("%s: notified of %q, want %q", when, w.said, want)
	}
}

// lastHeard sets when the router was last heard from.
func lastHeard(s *Store, id string, ago time.Duration) {
	s.state.Routers[id].LastPollAt = time.Now().Add(-ago)
}

func polls(t *testing.T, s *Store, id string) {
	t.Helper()
	if _, err := s.Dequeue(id); err != nil {
		t.Fatalf("Dequeue: %v", err)
	}
}

func TestOfflineWatcher_NotifiesOnTransitions(t *testing.T) {
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	polls(t, store, "r1")
	w := watch(t, store)
	w.expect(t, "at the start")

	w.started = w.started.Add(-time.Hour)
	lastHeard(store, "r1", 2*testThreshold)
	w.expect(t, "after it went quiet", "r1 false")
	w.expect(t, "still quiet", "r1 false")

	polls(t, store, "r1")
	w.expect(t, "back", "r1 false", "r1 true")
	w.expect(t, "still there", "r1 false", "r1 true")
}

func TestOfflineWatcher_IgnoresNeverConnectedRouter(t *testing.T) {
	store := newBotStore(t)
	mustRegister(t, store, "r-new")
	w := watch(t, store)
	w.started = w.started.Add(-time.Hour)
	w.expect(t, "never connected")
}

func TestOfflineWatcher_ForgetsARemovedRouter(t *testing.T) {
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	polls(t, store, "r1")
	w := watch(t, store)
	w.started = w.started.Add(-time.Hour)
	lastHeard(store, "r1", time.Hour)
	w.expect(t, "gone", "r1 false")
	if err := store.RemoveRouter("r1"); err != nil {
		t.Fatalf("RemoveRouter: %v", err)
	}
	w.expect(t, "removed", "r1 false")
	mustRegister(t, store, "r1")
	polls(t, store, "r1")
	w.expect(t, "another one of that name", "r1 false")
}

// The server itself was down for an hour, and is restarted once more right after that.
func TestOfflineWatcher_ServerWasDown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	load := func() *Store {
		t.Helper()
		s, err := LoadStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	store := load()
	for id, silent := range map[string]time.Duration{"dies": 0, "is-away": 5 * time.Hour, "returns": 5 * time.Hour, "stays": 0, "was-busy": 4 * time.Minute} {
		mustRegister(t, store, id)
		polls(t, store, id)
		lastHeard(store, id, silent)
	}
	store.state.Routers["was-busy"].Running = &Command{ID: "1", Action: ActionUpdateCore}
	store.state.Routers["was-busy"].RunningSince = time.Now().Add(-4 * time.Minute)
	w := watch(t, store)
	w.started = w.started.Add(-10 * time.Hour)
	w.expect(t, "before it goes down", "is-away false", "returns false")

	const down = time.Hour
	for _, rs := range store.state.Routers {
		rs.LastPollAt = rs.LastPollAt.Add(-down)
		rs.RunningSince = rs.RunningSince.Add(-down)
	}
	for _, start := range []string{"first", "second"} {
		if err := store.Flush(); err != nil {
			t.Fatal(err)
		}
		store = load()
		w = watch(t, store)
		w.expect(t, "right after the "+start+" start")
		polls(t, store, "stays")
		polls(t, store, "was-busy")
		w.expect(t, "those that were there poll again")
	}
	polls(t, store, "returns")
	w.expect(t, "one that was away polls again", "returns true")
	w.started = w.started.Add(-2 * testThreshold)
	w.expect(t, "one that was there has not come back", "returns true", "dies false")
}

// A router that is busy with a command cannot poll, and is not offline for that.
func TestOfflineWatcher_BusyRouter(t *testing.T) {
	for name, tc := range map[string]struct {
		action string
		busy   time.Duration
		want   []string
	}{
		"a core update takes its minutes": {ActionUpdateCore, 4 * time.Minute, nil},
		"but not that many":               {ActionUpdateCore, 10 * time.Minute, []string{"r1 false"}},
		"a status takes no minutes":       {ActionStatus, 4 * time.Minute, []string{"r1 false"}},
	} {
		t.Run(name, func(t *testing.T) {
			store := newBotStore(t)
			mustRegister(t, store, "r1")
			if _, err := store.Enqueue("r1", tc.action, nil); err != nil {
				t.Fatal(err)
			}
			w := watch(t, store)
			polls(t, store, "r1")
			w.expect(t, "it has just fetched the command")
			w.started = w.started.Add(-time.Hour)
			lastHeard(store, "r1", tc.busy)
			store.state.Routers["r1"].RunningSince = time.Now().Add(-tc.busy)
			w.expect(t, "it is still at it", tc.want...)
			if tc.want == nil {
				// The answer is a sign of life: the next poll is yet to come.
				store.RecordResult("r1", Result{CommandID: store.state.Routers["r1"].Running.ID})
				w.expect(t, "it is done")
			}
		})
	}
}
