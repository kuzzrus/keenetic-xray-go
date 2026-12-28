package botcontrol

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStore_EnqueueDequeueFIFO(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}

	mustRegister(t, s, "router-1")

	id1, err := s.Enqueue("router-1", ActionStatus, nil)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	id2, err := s.Enqueue("router-1", ActionSwitchPrimary, []string{"x"})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if id1 == id2 {
		t.Fatalf("Enqueue returned the same ID twice: %q", id1)
	}

	got, err := s.Dequeue("router-1")
	if err != nil {
		t.Fatalf("Dequeue: %v", err)
	}
	if got == nil || got.ID != id1 || got.Action != ActionStatus {
		t.Errorf("first Dequeue = %+v, want ID=%s Action=%s", got, id1, ActionStatus)
	}

	got, err = s.Dequeue("router-1")
	if err != nil {
		t.Fatalf("Dequeue: %v", err)
	}
	if got == nil || got.ID != id2 || got.Action != ActionSwitchPrimary {
		t.Errorf("second Dequeue = %+v, want ID=%s Action=%s", got, id2, ActionSwitchPrimary)
	}

	got, err = s.Dequeue("router-1")
	if err != nil {
		t.Fatalf("Dequeue: %v", err)
	}
	if got != nil {
		t.Errorf("third Dequeue = %+v, want nil (queue empty)", got)
	}
}

func TestStore_DequeueUnknownRouterIsEmptyNotError(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	cmd, err := s.Dequeue("never-seen")
	if err != nil {
		t.Fatalf("Dequeue: %v", err)
	}
	if cmd != nil {
		t.Errorf("Dequeue on unknown router = %+v, want nil", cmd)
	}
}

func TestStore_RecordResultAndLastResult(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if r := s.LastResult("router-1"); r != nil {
		t.Errorf("LastResult before any result = %+v, want nil", r)
	}

	result := Result{CommandID: "abc", Output: "did status", Completed: time.Now()}
	s.RecordResult("router-1", result)

	got := s.LastResult("router-1")
	if got == nil || got.CommandID != "abc" || got.Output != "did status" {
		t.Errorf("LastResult = %+v, want CommandID=abc Output=\"did status\"", got)
	}

	// A second result replaces the first.
	result2 := Result{CommandID: "def", Output: "did switch_primary", Completed: time.Now()}
	s.RecordResult("router-1", result2)
	got = s.LastResult("router-1")
	if got == nil || got.CommandID != "def" {
		t.Errorf("LastResult after second record = %+v, want CommandID=def", got)
	}
}

// TestStore_ResultFor_SurvivesLaterCommandsResult is the regression test
// for BOT-01's result-clobbering gap: a second command's result used to
// replace LastResult before the first command's own AwaitResult had a
// chance to observe it, timing that caller out despite the router having
// genuinely answered. ResultFor must still find the first result even
// after the second has also been recorded.
func TestStore_ResultFor_SurvivesLaterCommandsResult(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	first := Result{CommandID: "first", Output: "did status", Completed: time.Now()}
	s.RecordResult("router-1", first)
	second := Result{CommandID: "second", Output: "did switch_primary", Completed: time.Now()}
	s.RecordResult("router-1", second)

	if got := s.ResultFor("router-1", "first"); got == nil || got.Output != "did status" {
		t.Errorf("ResultFor(first) = %+v, want the first command's own result, not lost to the second's", got)
	}
	if got := s.ResultFor("router-1", "second"); got == nil || got.Output != "did switch_primary" {
		t.Errorf("ResultFor(second) = %+v", got)
	}
	// LastResult keeps its existing "most recent" meaning.
	if got := s.LastResult("router-1"); got == nil || got.CommandID != "second" {
		t.Errorf("LastResult = %+v, want the second (most recent) result", got)
	}
}

// TestStore_ResultFor_BoundedHistory checks the history's size cap: old
// entries fall off once more than maxRecentResults have been recorded, so
// the server's memory can't grow without bound.
func TestStore_ResultFor_BoundedHistory(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	for i := 0; i < maxRecentResults+3; i++ {
		id := fmt.Sprintf("cmd-%d", i)
		s.RecordResult("router-1", Result{CommandID: id, Completed: time.Now()})
	}
	if got := s.ResultFor("router-1", "cmd-0"); got != nil {
		t.Errorf("ResultFor(cmd-0) = %+v, want nil -- it should have aged out of the bounded history", got)
	}
	if got := s.ResultFor("router-1", fmt.Sprintf("cmd-%d", maxRecentResults+2)); got == nil {
		t.Error("ResultFor for the most recent command should still be found")
	}
}

// TestStore_Dequeue_RollsBackOnSaveFailure is the regression test for the
// gap the audit found worse than its own framing: Dequeue used to pop
// the command from memory *first*, and only then try to save -- a save
// failure returned an error but left the command permanently gone from
// both memory and disk, not merely "not yet delivered". A failed save
// must leave the command queued for the next poll to retry.
func TestStore_Dequeue_RollsBackOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	// A file where saveLocked's own MkdirAll(filepath.Dir(s.path), ...)
	// expects a directory -- makes every save fail deterministically,
	// cross-platform, without needing OS-specific permission tricks.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Store{path: filepath.Join(blocker, "queue.json"), state: newStoreState()}
	s.state.Registry["router-1"] = &RouterRecord{Token: "x"}

	if _, err := s.Enqueue("router-1", ActionStatus, nil); err == nil {
		t.Fatal("Enqueue should fail too (same broken path), got nil error")
	}
	if n := s.PendingCount("router-1"); n != 0 {
		t.Errorf("%d commands queued after a failed Enqueue, want none: the operator has been told so", n)
	}
	// Nothing to do is an answer that needs no disk.
	if cmd, err := s.Dequeue("router-1"); cmd != nil || err != nil {
		t.Errorf("Dequeue with nothing queued = %+v, %v; want nil, nil", cmd, err)
	}
	// Enqueue's own save failure aside, force a command into Pending
	// directly so Dequeue has something to (fail to) pop.
	rs := s.routerLocked("router-1")
	rs.Pending = []Command{{ID: "c1", Action: ActionStatus}}

	cmd, err := s.Dequeue("router-1")
	if err == nil {
		t.Fatal("Dequeue should have failed to save, got nil error")
	}
	if cmd != nil {
		t.Errorf("Dequeue = %+v, want nil on a save failure", cmd)
	}
	if len(rs.Pending) != 1 || rs.Pending[0].ID != "c1" {
		t.Errorf("Pending after a failed Dequeue = %+v, want the command still queued for retry", rs.Pending)
	}
}

func TestStore_PendingCount(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if n := s.PendingCount("router-1"); n != 0 {
		t.Errorf("PendingCount on unknown router = %d, want 0", n)
	}
	mustRegister(t, s, "router-1")

	if _, err := s.Enqueue("router-1", ActionStatus, nil); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, err := s.Enqueue("router-1", ActionSwitchPrimary, nil); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if n := s.PendingCount("router-1"); n != 2 {
		t.Errorf("PendingCount = %d, want 2", n)
	}

	if _, err := s.Dequeue("router-1"); err != nil {
		t.Fatalf("Dequeue: %v", err)
	}
	if n := s.PendingCount("router-1"); n != 1 {
		t.Errorf("PendingCount after one Dequeue = %d, want 1", n)
	}
}

func TestStore_RouterIDsSorted(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	mustRegister(t, s, "zeta")
	mustRegister(t, s, "alpha")
	if _, err := s.Enqueue("zeta", ActionStatus, nil); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, err := s.Enqueue("alpha", ActionStatus, nil); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	ids := s.RouterIDs()
	if len(ids) != 2 || ids[0] != "alpha" || ids[1] != "zeta" {
		t.Errorf("RouterIDs = %v, want [alpha zeta]", ids)
	}
}

func TestStore_PersistsAcrossReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "queue.json")

	s1, err := LoadStore(path)
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	mustRegister(t, s1, "router-1")
	id, err := s1.Enqueue("router-1", ActionStatus, nil)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	s2, err := LoadStore(path)
	if err != nil {
		t.Fatalf("reload LoadStore: %v", err)
	}
	cmd, err := s2.Dequeue("router-1")
	if err != nil {
		t.Fatalf("Dequeue after reload: %v", err)
	}
	if cmd == nil || cmd.ID != id {
		t.Errorf("Dequeue after reload = %+v, want ID=%s", cmd, id)
	}
}

func TestStore_LoadStoreMissingFileIsEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist.json")

	s, err := LoadStore(path)
	if err != nil {
		t.Fatalf("LoadStore on missing file: %v", err)
	}
	if len(s.RouterIDs()) != 0 {
		t.Errorf("fresh store should have no routers, got %v", s.RouterIDs())
	}
}

func TestStore_AwaitResult_ReturnsImmediatelyIfAlreadyPresent(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	s.RecordResult("router-1", Result{CommandID: "abc", Output: "ok"})

	start := time.Now()
	result, ok := s.AwaitResult(context.Background(), "router-1", "abc", time.Second)
	if !ok || result == nil || result.Output != "ok" {
		t.Fatalf("AwaitResult = %+v, %v, want ok=true Output=ok", result, ok)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("AwaitResult took %v for an already-present result, want near-instant", elapsed)
	}
}

func TestStore_AwaitResult_SeesLaterResult(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}

	go func() {
		time.Sleep(50 * time.Millisecond)
		s.RecordResult("router-1", Result{CommandID: "target", Output: "eventually"})
	}()

	result, ok := s.AwaitResult(context.Background(), "router-1", "target", 2*time.Second)
	if !ok || result == nil || result.Output != "eventually" {
		t.Fatalf("AwaitResult = %+v, %v, want ok=true Output=eventually", result, ok)
	}
}

func TestStore_AwaitResult_TimesOut(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	result, ok := s.AwaitResult(context.Background(), "router-1", "never-comes", 100*time.Millisecond)
	if ok || result != nil {
		t.Errorf("AwaitResult = %+v, %v, want ok=false nil on timeout", result, ok)
	}
}

func TestStore_AwaitResult_IgnoresMismatchedCommandID(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	s.RecordResult("router-1", Result{CommandID: "stale", Output: "old"})
	result, ok := s.AwaitResult(context.Background(), "router-1", "fresh", 100*time.Millisecond)
	if ok || result != nil {
		t.Errorf("AwaitResult = %+v, %v, want ok=false (stale result must not match)", result, ok)
	}
}

func TestStore_AwaitResult_ContextCancelled(t *testing.T) {
	s, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, ok := s.AwaitResult(ctx, "router-1", "id", time.Second)
	if ok || result != nil {
		t.Errorf("AwaitResult with cancelled context = %+v, %v, want ok=false", result, ok)
	}
}

func TestStore_EnqueueOnce(t *testing.T) {
	s, err := LoadStore(filepath.Join(t.TempDir(), "queue.json"))
	if err != nil {
		t.Fatal(err)
	}
	mustRegister(t, s, "r1")
	first, err := s.EnqueueOnce("r1", ActionSelfUpdate)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := s.EnqueueOnce("r1", ActionSelfUpdate); err != nil || again != first {
		t.Errorf("a second one = %q, %v; want the first, %q", again, err, first)
	}
	other, _ := s.EnqueueOnce("r1", ActionStatus)
	if n := s.PendingCount("r1"); n != 2 || other == first {
		t.Errorf("%d commands queued, want 2: another action is another command", n)
	}
	if !s.Queued("r1", first) || s.Queued("r2", first) {
		t.Error("Queued: want the command with its own router, before it is fetched")
	}
	if cmd, err := s.Dequeue("r1"); err != nil || cmd.ID != first {
		t.Fatalf("Dequeue = %+v, %v", cmd, err)
	}
	if s.Queued("r1", first) {
		t.Error("Queued still says so after the router has fetched it")
	}
	if next, err := s.EnqueueOnce("r1", ActionSelfUpdate); err != nil || next == first {
		t.Errorf("after the first was fetched = %q, %v; want a new one", next, err)
	}
}

// Three routers that ask for work every few seconds must not have the file written
// anew each time; what they have changed is written by Flush.
func TestStore_PollsDoNotWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	s, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	mustRegister(t, s, "r1")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	files := func() string {
		t.Helper()
		var all string
		for _, p := range []string{path, path + registryCopy} {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			all += string(data)
		}
		return all
	}
	before := files()
	polls(t, s, "r1")
	s.SetStatus("r1", "agent: v1.2.3")
	s.RecordResult("r1", Result{CommandID: "x", Output: "a log with a secret in it"})
	if files() != before {
		t.Error("a poll, a heartbeat or a result has written the file")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files(), "secret") {
		t.Error("an answer is in the file; only who waits for it needs it")
	}
	again, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	r := again.Routers()[0]
	if r.LastPollAt.IsZero() || r.LastStatus != "agent: v1.2.3" {
		t.Errorf("after a restart: %+v, want the time of the last poll and the status", r)
	}
	if err := again.Restored(); err != nil {
		t.Errorf("Restored = %v", err)
	}
}

// A button may be older than the removal of its router. What it queued would run
// when one of that name is added again.
func TestStore_NothingForAnUnregisteredRouter(t *testing.T) {
	s := newBotStore(t)
	mustRegister(t, s, "home")
	if err := s.RemoveRouter("home"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enqueue("home", ActionDaemonRestart, nil); err == nil {
		t.Error("Enqueue for a removed router: want an error")
	}
	if _, err := s.EnqueueOnce("home", ActionSelfUpdate); err == nil {
		t.Error("EnqueueOnce for a removed router: want an error")
	}
	// Left behind by a version that did take them.
	s.state.Routers["home"] = &RouterState{Pending: []Command{{ID: "old", Action: ActionDaemonRestart}}}
	mustRegister(t, s, "home")
	if cmd, err := s.Dequeue("home"); cmd != nil || err != nil {
		t.Errorf("the new router fetched %+v, %v; want nothing", cmd, err)
	}
}

// A store that cannot be read must not cost the routers: each would have to be
// configured again, on the spot.
func TestStore_DamagedFile(t *testing.T) {
	for name, damage := range map[string]func(path string) error{
		"cut off": func(path string) error { return os.Truncate(path, 40) },
		"empty":   func(path string) error { return os.Truncate(path, 0) },
		"gone":    os.Remove,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "queue.json")
			s, err := LoadStore(path)
			if err != nil {
				t.Fatal(err)
			}
			token, err := s.AddRouter("home", "Дом")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Enqueue("home", ActionDaemonRestart, nil); err != nil {
				t.Fatal(err)
			}
			if err := s.Flush(); err != nil {
				t.Fatal(err)
			}
			if err := damage(path); err != nil {
				t.Fatal(err)
			}

			s, err = LoadStore(path)
			if err != nil {
				t.Fatalf("LoadStore: %v; want the routers from the copy", err)
			}
			if s.Restored() == nil {
				t.Error("Restored = nil: the operator would not learn of it")
			}
			if got, ok := s.TokenFor("home"); !ok || got != token || s.NameFor("home") != "Дом" {
				t.Errorf("the router's token = %q, %v, its name %q; want what it was registered with", got, ok, s.NameFor("home"))
			}
			if n := s.PendingCount("home"); n != 0 {
				t.Errorf("%d commands came back with the copy, want none", n)
			}
			if _, err := os.Stat(path + damagedStore); (err == nil) == (name == "gone") {
				t.Errorf("the damaged file kept: %v", err == nil)
			}
			if err := s.saveLocked(); err != nil {
				t.Fatal(err)
			}
			if s, err = LoadStore(path); err != nil || s.Restored() != nil || !s.HasRouter("home") {
				t.Errorf("the next start: %v, %v; want an ordinary one", err, s)
			}
		})
	}
}

func TestStore_DamagedFileWithoutACopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	if err := os.WriteFile(path, []byte(`{"routers": {`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(path); err == nil {
		t.Error("LoadStore of a damaged file with nothing to replace it: want an error")
	}
	if data, err := os.ReadFile(path); err != nil || len(data) == 0 {
		t.Errorf("the damaged file: %q, %v; want it left alone", data, err)
	}
}

// A router that asks for work has no answer left to give: whoever waits for one is
// told, instead of waiting for nothing.
func TestStore_CommandWithoutAnOutcome(t *testing.T) {
	s := newBotStore(t)
	mustRegister(t, s, "home")
	id, err := s.Enqueue("home", ActionStatus, nil)
	if err != nil {
		t.Fatal(err)
	}
	polls(t, s, "home")
	if r := s.ResultFor("home", id); r != nil {
		t.Fatalf("an outcome as soon as the command is fetched: %+v", r)
	}
	polls(t, s, "home")
	if r, ok := s.AwaitResult(t.Context(), "home", id, time.Minute); !ok || !strings.Contains(r.Err, "чем она кончилась") {
		t.Errorf("AwaitResult = %+v, %v; want an error that says the outcome is unknown", r, ok)
	}

	id, _ = s.Enqueue("home", ActionStatus, nil)
	polls(t, s, "home")
	s.RecordResult("home", Result{CommandID: id, Output: "fine"})
	polls(t, s, "home")
	if r := s.ResultFor("home", id); r == nil || r.Err != "" || r.Output != "fine" {
		t.Errorf("an answered command after the next poll: %+v", r)
	}
}

// A router's admin token or a link with a key is in the file for as long as it waits
// for the router, and not a moment longer.
func TestStore_FetchedSecretLeavesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	s, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	mustRegister(t, s, "home")
	if _, err := s.Enqueue("home", ActionRCIToken, []string{"made-up-secret"}); err != nil {
		t.Fatal(err)
	}
	cmd, err := s.Dequeue("home")
	if err != nil || len(cmd.Args) != 1 || cmd.Args[0] != "made-up-secret" {
		t.Fatalf("Dequeue = %+v, %v; want the token", cmd, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "made-up-secret") || !strings.Contains(string(data), cmd.ID) {
		t.Errorf("the file after the router has fetched it (%v):\n%s\nwant the command without its arguments", err, data)
	}
}

// An older version, back for a while after a failed update, writes no second copy.
func TestStore_CopyCatchesUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	s, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	mustRegister(t, s, "home")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	mustRegister(t, s, "added-by-the-old-one") // and no Flush, which writes the copy
	if s, err = LoadStore(path); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path + registryCopy)
	if err != nil || !strings.Contains(string(second), "added-by-the-old-one") {
		t.Errorf("the second copy after the next start (%v):\n%s", err, second)
	}
}
