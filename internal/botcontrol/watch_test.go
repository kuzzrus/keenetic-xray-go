package botcontrol

import (
	"fmt"
	"os"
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
	w.begin(testThreshold)
	return w
}

func (w *watched) expect(t *testing.T, when string, want ...string) {
	t.Helper()
	w.scan(testThreshold)
	if !slices.Equal(w.said, want) {
		t.Fatalf("%s: notified of %q, want %q", when, w.said, want)
	}
}

// ago is when the router was last heard from.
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
	if _, tracked := w.online["r-new"]; tracked {
		t.Error("a never-connected router should not be tracked")
	}
}

func TestOfflineWatcher_DropsStateForRemovedRouter(t *testing.T) {
	store := newBotStore(t)
	mustRegister(t, store, "gone")
	polls(t, store, "gone")
	w := watch(t, store)
	if _, ok := w.online["gone"]; !ok {
		t.Fatal("precondition: router should be tracked from the start")
	}
	if err := store.RemoveRouter("gone"); err != nil {
		t.Fatalf("RemoveRouter: %v", err)
	}
	w.expect(t, "removed")
	if _, ok := w.online["gone"]; ok {
		t.Error("state for a removed router should be dropped")
	}
}

// The server itself was down for an hour. Which of the routers were there before
// that is what decides who is news now.
func TestOfflineWatcher_ServerWasDown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	before, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	const down = time.Hour
	for id, silent := range map[string]time.Duration{"stays": 0, "dies": 0, "returns": 5 * time.Hour, "is-away": 5 * time.Hour, "was-busy": 4 * time.Minute} {
		mustRegister(t, before, id)
		polls(t, before, id)
		lastHeard(before, id, down+silent)
	}
	before.state.Routers["was-busy"].Running = &Command{ID: "1", Action: ActionUpdateCore}
	before.state.Routers["was-busy"].RunningSince = time.Now().Add(-down - 4*time.Minute)
	if err := before.Flush(); err != nil {
		t.Fatal(err)
	}
	stopped := time.Now().Add(-down)
	if err := os.Chtimes(path, stopped, stopped); err != nil {
		t.Fatal(err)
	}

	store, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	w := watch(t, store)
	w.expect(t, "right after the start")
	polls(t, store, "stays")
	polls(t, store, "was-busy")
	w.expect(t, "those that were there poll again")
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
