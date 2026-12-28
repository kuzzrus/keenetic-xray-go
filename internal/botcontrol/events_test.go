package botcontrol

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
)

func TestMerge(t *testing.T) {
	a := make(chan Event, 2)
	b := make(chan Event, 1)
	a <- Event{Kind: "a1"}
	b <- Event{Kind: "b1"}
	a <- Event{Kind: "a2"}
	close(a)
	close(b)

	got := map[string]bool{}
	out := Merge(context.Background(), a, b, nil)
	for ev := range out {
		got[ev.Kind] = true
	}
	for _, k := range []string{"a1", "a2", "b1"} {
		if !got[k] {
			t.Errorf("Merge dropped %q (got %v)", k, got)
		}
	}
}

func TestMerge_ClosesWhenInputsClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	// A realistic input: forwards nothing and closes when ctx is done,
	// like FailoverEvents/WatchStuckPrimary do.
	in := make(chan Event)
	go func() { <-ctx.Done(); close(in) }()

	out := Merge(ctx, in)
	cancel()
	select {
	case _, ok := <-out:
		if ok {
			t.Error("expected the merged channel to close once its input closed")
		}
	case <-time.After(time.Second):
		t.Error("Merge did not close after its input closed")
	}
}

func TestWatchStuckPrimary(t *testing.T) {
	old := stuckWatchInterval
	stuckWatchInterval = 20 * time.Millisecond
	t.Cleanup(func() { stuckWatchInterval = old })

	t0 := time.Now().Add(-10 * time.Minute)
	var role atomic.Int32 // failover.Role -- the watcher reads it from another goroutine
	role.Store(int32(failover.RoleBackup))
	snap := func(context.Context) (failover.Snapshot, bool) {
		return failover.Snapshot{
			LiveRole:      failover.Role(role.Load()),
			StartedAt:     time.Now().Add(-time.Hour),
			LeftPrimaryAt: t0,
		}, true
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := make(chan Event, 4)
	out := WatchStuckPrimary(ctx, snap, 5*time.Minute, in)

	// Input passes through untouched.
	in <- Event{Kind: "failover", Text: "x"}
	if ev := recvEvent(t, out); ev.Kind != "failover" {
		t.Fatalf("passthrough = %+v", ev)
	}

	// On backup 10min > 5min threshold -> one advisory.
	ev := recvEvent(t, out)
	if ev.Kind != "primary_stuck" || !strings.Contains(ev.Text, "primary недоступен") {
		t.Fatalf("advisory = %+v", ev)
	}

	// No repeat while still stuck.
	select {
	case dup := <-out:
		t.Fatalf("second advisory emitted: %+v", dup)
	case <-time.After(120 * time.Millisecond):
	}

	// Recover to primary, then drop again -> re-armed, fires once more.
	role.Store(int32(failover.RolePrimary))
	time.Sleep(80 * time.Millisecond)
	role.Store(int32(failover.RoleBackup))
	if ev := recvEvent(t, out); ev.Kind != "primary_stuck" {
		t.Fatalf("re-armed advisory = %+v", ev)
	}
}

func TestWatchStuckPrimary_DisabledWhenZero(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := make(chan Event, 2)
	out := WatchStuckPrimary(ctx, func(context.Context) (failover.Snapshot, bool) {
		return failover.Snapshot{LiveRole: failover.RoleBackup, StartedAt: time.Now().Add(-24 * time.Hour)}, true
	}, 0, in)

	in <- Event{Kind: "daemon_start", Text: "y"}
	if ev := recvEvent(t, out); ev.Kind != "daemon_start" {
		t.Fatalf("passthrough with watch off = %+v", ev)
	}
	select {
	case ev := <-out:
		t.Fatalf("advisory emitted with after=0: %+v", ev)
	case <-time.After(120 * time.Millisecond):
	}
}

func TestRenderFailoverEvent_XrayCrashLoop(t *testing.T) {
	var leftPrimaryAt time.Time
	ev, fwd := renderFailoverEvent(failover.Event{
		Kind: failover.EventXrayCrashLoop, At: time.Now(), Detail: "5 раз за 5 мин",
	}, &leftPrimaryAt)
	if !fwd || ev.Kind != "xray_crashloop" {
		t.Fatalf("render = %+v, fwd=%v", ev, fwd)
	}
	if !strings.Contains(ev.Text, "5 раз за 5 мин") || !strings.Contains(ev.Text, "/logs") {
		t.Errorf("text = %q, want it to carry the detail and point at /logs", ev.Text)
	}
}

func TestRenderFailoverEvent_BackupRotated(t *testing.T) {
	var leftPrimaryAt time.Time
	ev, fwd := renderFailoverEvent(failover.Event{
		Kind: failover.EventBackupRotated, At: time.Now(), Detail: "backup1 недоступен, пробую backup2 из пула подписки",
	}, &leftPrimaryAt)
	if !fwd || ev.Kind != "backup_rotated" {
		t.Fatalf("render = %+v, fwd=%v", ev, fwd)
	}
	if !strings.Contains(ev.Text, "backup1") || !strings.Contains(ev.Text, "backup2") {
		t.Errorf("text = %q, want it to carry the detail verbatim", ev.Text)
	}
}

func TestRenderFailoverEvent_TunSuspended(t *testing.T) {
	var leftPrimaryAt time.Time
	ev, fwd := renderFailoverEvent(failover.Event{
		Kind: failover.EventTunSuspended, At: time.Now(), Detail: "xray падал 3 раза подряд сразу после добавления TUN-inbound — снял его",
	}, &leftPrimaryAt)
	if !fwd || ev.Kind != "tun_suspended" {
		t.Fatalf("render = %+v, fwd=%v", ev, fwd)
	}
	if !strings.Contains(ev.Text, "TUN-inbound") {
		t.Errorf("text = %q, want it to carry the detail verbatim", ev.Text)
	}
}

func TestRenderFailoverEvent_TunGate(t *testing.T) {
	var leftPrimaryAt time.Time
	closed, fwd := renderFailoverEvent(failover.Event{
		Kind: failover.EventTunGateClosed, At: time.Now(), Detail: "туннель не отвечает (3 проверок подряд: таймаут)",
	}, &leftPrimaryAt)
	if !fwd || closed.Kind != "tun_gate_closed" || !strings.Contains(closed.Text, "таймаут") || !strings.Contains(closed.Text, "напрямую") {
		t.Fatalf("closed render = %+v, fwd=%v", closed, fwd)
	}
	opened, fwd := renderFailoverEvent(failover.Event{
		Kind: failover.EventTunGateOpened, At: time.Now(), Detail: "туннель снова отвечает",
	}, &leftPrimaryAt)
	if !fwd || opened.Kind != "tun_gate_opened" || !strings.Contains(opened.Text, "снова отвечает") {
		t.Fatalf("opened render = %+v, fwd=%v", opened, fwd)
	}
}

func TestFailoverEvents_RendersAndCloses(t *testing.T) {
	in := make(chan failover.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	out := FailoverEvents(ctx, in)

	in <- failover.Event{Kind: failover.EventDaemonStart, At: time.Now()}
	if ev := recvEvent(t, out); ev.Kind != "daemon_start" || !strings.Contains(ev.Text, "демон") {
		t.Errorf("daemon_start rendered as %+v", ev)
	}

	in <- failover.Event{
		Kind: failover.EventFailover,
		From: failover.StateActivePrimary,
		To:   failover.StateCooldown,
		At:   time.Now(),
	}
	if ev := recvEvent(t, out); ev.Kind != "failover" || !strings.Contains(ev.Text, "backup") {
		t.Errorf("failover rendered as %+v", ev)
	}

	cancel()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-out:
			if !ok {
				return // closed on ctx cancel -- correct
			}
		case <-deadline:
			t.Fatal("FailoverEvents did not close its output after ctx cancel")
		}
	}
}

func TestRenderFailoverEvent_Kinds(t *testing.T) {
	cases := []struct {
		name        string
		in          failover.Event
		wantForward bool
		wantKind    string // only checked when wantForward
	}{
		{"daemon start", failover.Event{Kind: failover.EventDaemonStart}, true, "daemon_start"},
		{"fail away from primary", failover.Event{Kind: failover.EventFailover, From: failover.StateActivePrimary, To: failover.StateCooldown}, true, "failover"},
		{"confirmed recovery", failover.Event{Kind: failover.EventFailover, From: failover.StateConfirmingRecovery, To: failover.StateCooldown}, true, "recovered"},
		{"rollback", failover.Event{Kind: failover.EventFailover, From: failover.StateConfirmingRecovery, To: failover.StateActiveBackup}, true, "failover"},
		// Internal churn -- coalesced away, not notified.
		{"settle onto primary", failover.Event{Kind: failover.EventFailover, From: failover.StateCooldown, To: failover.StateActivePrimary}, false, ""},
		{"enter recovery testing", failover.Event{Kind: failover.EventFailover, From: failover.StateCooldown, To: failover.StateTestingRecovery}, false, ""},
		{"switch back, confirming", failover.Event{Kind: failover.EventFailover, From: failover.StateTestingRecovery, To: failover.StateConfirmingRecovery}, false, ""},
	}
	for _, c := range cases {
		var leftAt time.Time
		ev, forward := renderFailoverEvent(c.in, &leftAt)
		if forward != c.wantForward {
			t.Errorf("%s: forward = %v, want %v", c.name, forward, c.wantForward)
			continue
		}
		if forward && ev.Kind != c.wantKind {
			t.Errorf("%s: Kind = %q, want %q", c.name, ev.Kind, c.wantKind)
		}
	}
}

func TestWithReason(t *testing.T) {
	if got := withReason("⚡ x", ""); got != "⚡ x" {
		t.Errorf("empty reason should leave text unchanged, got %q", got)
	}
	if got := withReason("⚡ x", "таймаут"); got != "⚡ x (таймаут)" {
		t.Errorf("got %q", got)
	}
}

func TestRenderFailoverEvent_AppendsReason(t *testing.T) {
	var leftAt time.Time
	ev, forward := renderFailoverEvent(failover.Event{
		Kind: failover.EventFailover, From: failover.StateActivePrimary, To: failover.StateCooldown,
		Detail: "таймаут",
	}, &leftAt)
	if !forward || !strings.Contains(ev.Text, "(таймаут)") {
		t.Errorf("left-primary event = %+v, forward=%v, want the reason appended", ev, forward)
	}

	leftAt = time.Time{}
	ev2, forward2 := renderFailoverEvent(failover.Event{
		Kind: failover.EventFailover, From: failover.StateConfirmingRecovery, To: failover.StateActiveBackup,
		Detail: "отказ соединения",
	}, &leftAt)
	if !forward2 || !strings.Contains(ev2.Text, "(отказ соединения)") {
		t.Errorf("rollback event = %+v, forward=%v, want the reason appended", ev2, forward2)
	}

	leftAt = time.Time{}
	ev3, _ := renderFailoverEvent(failover.Event{
		Kind: failover.EventFailover, From: failover.StateActivePrimary, To: failover.StateCooldown,
	}, &leftAt)
	if strings.Contains(ev3.Text, "(") {
		t.Errorf("no Detail -> no parens, got %q", ev3.Text)
	}
}

// A primary that failed again soon after a return: the message says how long
// the router stays away from it this time.
func TestRenderFailoverEvent_SaysHowLongItStaysOnBackup(t *testing.T) {
	for _, c := range []struct {
		from, to failover.State
		wait     time.Duration
		want     string
	}{
		{failover.StateActivePrimary, failover.StateCooldown, 0, "⚡ primary недоступен — уход на backup (таймаут)"},
		{failover.StateActivePrimary, failover.StateCooldown, 10*time.Minute - time.Millisecond, "⚡ primary снова недоступен — уход на backup на 10 мин (таймаут)"},
		{failover.StateActivePrimary, failover.StateCooldown, 30 * time.Second, "⚡ primary снова недоступен — уход на backup на 30 с (таймаут)"},
		{failover.StateConfirmingRecovery, failover.StateActiveBackup, 5 * time.Minute, "⚡ откат на backup на 5 мин — primary не удержался (таймаут)"},
		{failover.StateConfirmingRecovery, failover.StateActiveBackup, 0, "⚡ откат на backup — primary не удержался (таймаут)"},
	} {
		var leftAt time.Time
		ev, _ := renderFailoverEvent(failover.Event{
			Kind: failover.EventFailover, From: c.from, To: c.to, Wait: c.wait, Detail: "таймаут",
		}, &leftAt)
		if ev.Text != c.want {
			t.Errorf("got  %q\nwant %q", ev.Text, c.want)
		}
	}

	// What happens in between stays out of the chat.
	for _, tr := range [][2]failover.State{
		{failover.StateCooldown, failover.StateActiveBackup},
		{failover.StateActiveBackup, failover.StateTestingRecovery},
		{failover.StateTestingRecovery, failover.StateActiveBackup},
	} {
		leftAt := time.Now()
		if ev, fwd := renderFailoverEvent(failover.Event{Kind: failover.EventFailover, From: tr[0], To: tr[1], Wait: time.Minute}, &leftAt); fwd {
			t.Errorf("%s -> %s is sent to the chat: %q", tr[0], tr[1], ev.Text)
		}
	}
}

// The operator's switch to backup while primary is being tested makes the same
// transition as a backup that answers again: the words have to fit both.
func TestDescribeTransition_StayingOnBackup(t *testing.T) {
	tr := failover.Transition{From: failover.StateTestingRecovery, To: failover.StateActiveBackup, Wait: 5 * time.Minute}
	if got, want := describeTransition(tr), "остаюсь на backup ещё 5 мин"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	tr.Wait = 0
	if got, want := describeTransition(tr), "остаюсь на backup"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestWaitLine(t *testing.T) {
	if got, want := waitLine(7*time.Minute, 2), "⏳ primary падает раз за разом: на backup ещё 7 мин, потом проверю его снова"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got, want := waitLine(40*time.Second, 0), "⏳ на backup ещё 40 с, потом проверю primary"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestRenderFailoverEvent_CoalescesAndTimesRecovery(t *testing.T) {
	var leftAt time.Time
	t0 := time.Now()

	// Leave primary.
	ev, fwd := renderFailoverEvent(failover.Event{
		Kind: failover.EventFailover, From: failover.StateActivePrimary, To: failover.StateCooldown, At: t0,
	}, &leftAt)
	if !fwd || ev.Kind != "failover" {
		t.Fatalf("leave-primary: fwd=%v kind=%q", fwd, ev.Kind)
	}

	// Internal churn -- all dropped.
	for _, tr := range [][2]failover.State{
		{failover.StateCooldown, failover.StateTestingRecovery},
		{failover.StateTestingRecovery, failover.StateConfirmingRecovery},
	} {
		if _, fwd := renderFailoverEvent(failover.Event{
			Kind: failover.EventFailover, From: tr[0], To: tr[1], At: t0.Add(time.Minute),
		}, &leftAt); fwd {
			t.Errorf("%v->%v should be dropped", tr[0], tr[1])
		}
	}

	// Recovery confirmed 4 minutes later -- one message, with the elapsed note.
	ev, fwd = renderFailoverEvent(failover.Event{
		Kind: failover.EventFailover, From: failover.StateConfirmingRecovery, To: failover.StateCooldown, At: t0.Add(4 * time.Minute),
	}, &leftAt)
	if !fwd || ev.Kind != "recovered" {
		t.Fatalf("recovery: fwd=%v kind=%q", fwd, ev.Kind)
	}
	if !strings.Contains(ev.Text, "был на backup 4m") {
		t.Errorf("recovery text = %q, want the 'был на backup 4m' note", ev.Text)
	}
	if !leftAt.IsZero() {
		t.Error("leftPrimaryAt should be cleared after a recovery")
	}
}

func TestTelegramBot_NotifyEvent_MuteHoldsThroughRecovery(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}

	// Drive it past the flap threshold, interleaving recoveries the way a
	// real recover-then-fail-again storm does.
	for i := 0; i < flapThreshold+3; i++ {
		b.NotifyEvent("r1", Event{Kind: "failover", Text: "⚡ flap"})
		b.NotifyEvent("r1", Event{Kind: "recovered", Text: "✅ primary восстановился"})
	}

	settle(t, b)
	texts := fake.sentTexts()
	rawFlaps, recoveries := 0, 0
	for _, tx := range texts {
		if strings.Contains(tx, "⚡ flap") {
			rawFlaps++
		}
		if strings.Contains(tx, "восстановился") {
			recoveries++
		}
	}
	if rawFlaps >= flapThreshold {
		t.Errorf("raw flap messages not muted: %d\n%v", rawFlaps, texts)
	}
	if recoveries >= flapThreshold {
		t.Errorf("recovery messages should also be muted during a flap storm: %d\n%v", recoveries, texts)
	}
	if !anyContains(texts, "приглушены") {
		t.Errorf("expected a mute notice, got %v", texts)
	}

	// daemon_start clears the mute.
	b.NotifyEvent("r1", Event{Kind: "daemon_start", Text: "▶️ демон запущен"})
	settle(t, b)
	if !anyContains(fake.sentTexts(), "демон запущен") {
		t.Error("daemon_start must be delivered and clear the mute")
	}
	b.NotifyEvent("r1", Event{Kind: "failover", Text: "⚡ post-restart flap"})
	settle(t, b)
	if !anyContains(fake.sentTexts(), "post-restart flap") {
		t.Error("after daemon_start cleared the mute, a fresh failover should get through")
	}
}

func anyContains(xs []string, sub string) bool {
	for _, x := range xs {
		if strings.Contains(x, sub) {
			return true
		}
	}
	return false
}

func TestTelegramBot_FlapCheck(t *testing.T) {
	b := &TelegramBot{}

	for i := 0; i < flapThreshold-1; i++ {
		if drop, notice := b.flapCheck("r1", "%d %s %s"); drop || notice != "" {
			t.Fatalf("event %d passed through wrong: drop=%v notice=%q", i, drop, notice)
		}
	}
	drop, notice := b.flapCheck("r1", "%d %s %s")
	if drop || notice == "" {
		t.Fatalf("threshold event: want a mute notice, got drop=%v notice=%q", drop, notice)
	}
	if drop, _ := b.flapCheck("r1", "%d %s %s"); !drop {
		t.Fatal("event after the mute should be dropped")
	}

	b.clearFlap("r1")
	if drop, notice := b.flapCheck("r1", "%d %s %s"); drop || notice != "" {
		t.Fatalf("after clearFlap: drop=%v notice=%q", drop, notice)
	}

	// A different router is tracked independently.
	if drop, notice := b.flapCheck("r2", "%d %s %s"); drop || notice != "" {
		t.Fatalf("r2 first event: drop=%v notice=%q", drop, notice)
	}
}

func recvEvent(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for a rendered event")
		return Event{}
	}
}

func TestTelegramBot_NotifyEvent_SelfUpdate_EditsRememberedMessage(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}

	b.rememberSelfUpdateMsg("r1", 1, 42)
	b.NotifyEvent("r1", Event{Kind: "self_update", Text: "✅ обновление 0.32.16 → 0.32.17: демон в эфире"})

	fake.waitForEditContaining(t, 5*time.Second, "демон в эфире")
	edit := fake.lastEdit(t)
	if edit.ChatID != 1 || edit.MessageID != 42 {
		t.Errorf("edit = %+v, want chat 1 / message 42", edit)
	}
	if !strings.Contains(edit.Text, "демон в эфире") {
		t.Errorf("edit text = %q, want it to contain the confirmation", edit.Text)
	}
	if len(fake.sent) != 0 {
		t.Errorf("also sent %d new message(s), want none -- should only edit in place", len(fake.sent))
	}
}

func TestTelegramBot_NotifyEvent_SelfUpdate_NoClickOnRecordFallsBackToBroadcast(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}

	// No rememberSelfUpdateMsg call -- e.g. the update was triggered over
	// SSH/CLI, not the bot button.
	b.NotifyEvent("r1", Event{Kind: "self_update", Text: "✅ обновление ..."})
	settle(t, b)

	if len(fake.edits) != 0 {
		t.Errorf("edited %d message(s), want none -- nothing was on record to edit", len(fake.edits))
	}
	if len(fake.sent) != 1 {
		t.Fatalf("sent %d message(s), want exactly 1 broadcast", len(fake.sent))
	}
}

func TestTelegramBot_NotifyEvent_SelfUpdate_StaleClickFallsBackToBroadcast(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}

	b.rememberSelfUpdateMsg("r1", 1, 42)
	b.selfUpdateMu.Lock()
	m := b.selfUpdateMsgs["r1"]
	m.at = time.Now().Add(-selfUpdateMsgMaxAge - time.Minute)
	b.selfUpdateMsgs["r1"] = m
	b.selfUpdateMu.Unlock()

	b.NotifyEvent("r1", Event{Kind: "self_update", Text: "✅ обновление ..."})
	settle(t, b)

	if len(fake.edits) != 0 {
		t.Errorf("edited %d message(s), want none -- the remembered click is older than selfUpdateMsgMaxAge", len(fake.edits))
	}
	if len(fake.sent) != 1 {
		t.Errorf("sent %d message(s), want 1 broadcast", len(fake.sent))
	}
}

func TestTelegramBot_NotifyEvent_SelfUpdate_ConsumesTheEntry(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}

	b.rememberSelfUpdateMsg("r1", 1, 42)
	b.NotifyEvent("r1", Event{Kind: "self_update", Text: "✅ первое"})
	b.NotifyEvent("r1", Event{Kind: "self_update", Text: "✅ второе"})
	settle(t, b)
	fake.waitForEditContaining(t, 5*time.Second, "первое")

	if len(fake.edits) != 1 {
		t.Fatalf("edited %d message(s), want exactly 1 -- the entry is consumed after the first event", len(fake.edits))
	}
	if len(fake.sent) != 1 {
		t.Errorf("sent %d broadcast(s), want 1 -- the second event, with nothing left on record to edit", len(fake.sent))
	}
}
