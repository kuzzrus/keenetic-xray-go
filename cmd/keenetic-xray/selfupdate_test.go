package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/selfupdate"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
)

func drainOne(t *testing.T, ch <-chan botcontrol.Event) (botcontrol.Event, bool) {
	t.Helper()
	select {
	case ev, ok := <-ch:
		return ev, ok
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watchPostUpdate to finish")
		return botcontrol.Event{}, false
	}
}

func fixedState(st failover.State) steadyStateFn {
	return func(context.Context) (failover.State, bool) { return st, true }
}

// probeOK/probeFail stand in for watchPostUpdate's real xrayctl.Probe-based
// check in tests that don't need a real SOCKS listener.
func probeOK(context.Context) error   { return nil }
func probeFail(context.Context) error { return errProbeUnreachable }

var errProbeUnreachable = errors.New("probe: connection refused")

func TestWatchPostUpdate_NoMarker(t *testing.T) {
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateCooldown), probeOK,
		filepath.Join(t.TempDir(), "none.json"), out, func(string, ...any) {})
	if _, ok := <-out; ok {
		t.Error("no marker -> no event, channel just closes")
	}
}

func TestWatchPostUpdate_WarnsAboutIncompatibleSpare(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(dir, "config.json"))
	old := `{"primary_index":-1,"backup_index":-1,"profiles":[{"protocol":"amneziawg","address":"old.invalid","port":443,"awg":{"private_key":"test-key","peer_public_key":"peer","jc":"129"}}]}`
	if err := os.WriteFile(configPath(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "self-update.json")
	if err := selfupdate.WriteMarker(path, selfupdate.Marker{
		PrevVersion: "0.32.143", IPKURL: "https://example.invalid/old.ipk", StartedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, path, out, func(string, ...any) {})
	ev, ok := drainOne(t, out)
	if !ok || !strings.Contains(ev.Text, "исключён") || strings.Contains(ev.Text, "test-key") {
		t.Fatalf("unexpected update message: %q", ev.Text)
	}
}

func TestWatchPostUpdate_Healthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	if err := selfupdate.WriteMarker(path, selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, path, out, func(string, ...any) {})

	ev, ok := drainOne(t, out)
	if !ok || !strings.Contains(ev.Text, "✅") || !strings.Contains(ev.Text, "0.26.6") {
		t.Errorf("want a ✅ confirmation event, got %+v ok=%v", ev, ok)
	}
	if _, present := selfupdate.ReadMarker(path); present {
		t.Error("marker should be cleared once the daemon is confirmed up")
	}
}

// "Update" pressed again while the version that has just come up is being
// noted -- that asks the network, and may take a while: the marker of the new
// update is not cleared away with the old one's.
func TestWatchPostUpdate_LeavesTheMarkerOfAnUpdateBegunMeanwhile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	first := selfupdate.Marker{PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now().Add(-time.Minute).Truncate(time.Second)}
	second := selfupdate.Marker{PrevVersion: "0.26.7", IPKURL: "https://h/y.ipk", Arch: "aarch64-3.10", StartedAt: time.Now().Truncate(time.Second)}
	writeMarker := func(m selfupdate.Marker) {
		t.Helper()
		if err := selfupdate.WriteMarker(path, m); err != nil {
			t.Fatal(err)
		}
	}
	writeMarker(first)

	origArch, origSums := packageArch, releaseChecksums
	packageArch = func() (string, error) { return "aarch64-3.10", nil }
	releaseChecksums = func(context.Context, string) ([]byte, error) {
		writeMarker(second) // the second press, while the sums are on their way
		return nil, errors.New("no network")
	}
	t.Cleanup(func() { packageArch, releaseChecksums = origArch, origSums })

	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, path, out, func(string, ...any) {})
	if ev, ok := drainOne(t, out); !ok || !strings.Contains(ev.Text, "✅") {
		t.Errorf("want a ✅ confirmation event, got %+v ok=%v", ev, ok)
	}
	if got, present := selfupdate.ReadMarker(path); !present || got.PrevVersion != "0.26.7" {
		t.Errorf("the marker = %+v (there: %v), want the second update's left where it is", got, present)
	}
}

// Primary happens to be down right after the update, and the router works
// through its backup: up is up.
func TestWatchPostUpdate_HealthyOnBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	if err := selfupdate.WriteMarker(path, selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateTestingRecovery), probeOK, path, out, func(string, ...any) {})
	if ev, ok := drainOne(t, out); !ok || !strings.Contains(ev.Text, "✅") {
		t.Errorf("want a ✅ confirmation event, got %+v ok=%v", ev, ok)
	}
}

func TestWatchPostUpdate_Unhealthy_KeepsMarkerAndWarns(t *testing.T) {
	defer func(w, p time.Duration) { postUpdateWindow, postUpdatePoll = w, p }(postUpdateWindow, postUpdatePoll)
	postUpdateWindow, postUpdatePoll = 40*time.Millisecond, 10*time.Millisecond

	path := filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(path, selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(),
	})
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateCooldown), probeOK, path, out, func(string, ...any) {})

	ev, ok := drainOne(t, out)
	if !ok || !strings.Contains(ev.Text, "⚠️") || !strings.Contains(ev.Text, "self-rollback") {
		t.Errorf("want a ⚠️ warning naming the rollback command, got %+v", ev)
	}
	if _, present := selfupdate.ReadMarker(path); !present {
		t.Error("marker must be kept so `internal self-rollback` can use it")
	}
}

// TestWatchPostUpdate_StateSaysActiveButProbeNeverPasses_KeepsMarkerAndWarns
// is the regression test for the actual gap found by the 2026-09-20 audit:
// State() alone can report a false ActivePrimary indefinitely (most
// concretely in a single-profile setup, which runs with no health-check
// ticker at all -- if the very first SwitchLiveTo at daemon startup
// silently failed, nothing ever re-evaluates the Machine's state again).
// A state that never leaves ActivePrimary must NOT be declared healthy
// while the independent probe keeps failing.
func TestWatchPostUpdate_StateSaysActiveButProbeNeverPasses_KeepsMarkerAndWarns(t *testing.T) {
	defer func(w, p time.Duration) { postUpdateWindow, postUpdatePoll = w, p }(postUpdateWindow, postUpdatePoll)
	postUpdateWindow, postUpdatePoll = 40*time.Millisecond, 10*time.Millisecond

	path := filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(path, selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(),
	})
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeFail, path, out, func(string, ...any) {})

	ev, ok := drainOne(t, out)
	if !ok || !strings.Contains(ev.Text, "⚠️") || !strings.Contains(ev.Text, "self-rollback") {
		t.Errorf("want a ⚠️ warning despite State()==ActivePrimary, got %+v ok=%v", ev, ok)
	}
	if _, present := selfupdate.ReadMarker(path); !present {
		t.Error("marker must be kept -- a state that never leaves ActivePrimary must not clear it")
	}
}

// TestWatchPostUpdate_SameVersionReinstall_NotifiesAndClears covers the
// third UPD-02 gap: before this, a same-version reinstall's marker was
// silently cleared with no event at all, indistinguishable from the
// marker just having gotten lost -- real work happened (opkg genuinely
// reinstalled, the daemon genuinely restarted) and deserves its own
// confirmation, distinct from the stale-leftover case.
func TestWatchPostUpdate_SameVersionReinstall_NotifiesAndClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(path, selfupdate.Marker{
		PrevVersion: trimV(version.Version), IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(),
	})
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, path, out, func(string, ...any) {})

	ev, ok := drainOne(t, out)
	if !ok || !strings.Contains(ev.Text, "переустановка") || !strings.Contains(ev.Text, trimV(version.Version)) {
		t.Errorf("want a same-version reinstall confirmation, got %+v ok=%v", ev, ok)
	}
	if _, present := selfupdate.ReadMarker(path); present {
		t.Error("marker should be cleared after a confirmed same-version reinstall")
	}
}

func TestMarkerIsFreshForRollback(t *testing.T) {
	fresh := selfupdate.Marker{PrevVersion: "0.26.6", StartedAt: time.Now()}
	if !markerIsFreshForRollback(fresh, true, "0.31.7") {
		t.Error("a fresh marker for a different version should count as fresh")
	}
	if markerIsFreshForRollback(selfupdate.Marker{}, false, "0.31.7") {
		t.Error("no marker at all should never count as fresh")
	}
	stale := selfupdate.Marker{PrevVersion: "0.26.6", StartedAt: time.Now().Add(-30 * time.Minute)}
	if markerIsFreshForRollback(stale, true, "0.31.7") {
		t.Error("a marker older than autoRollbackMarkerWindow should not count as fresh")
	}
	alreadyBack := selfupdate.Marker{PrevVersion: "0.31.7", StartedAt: time.Now()}
	if markerIsFreshForRollback(alreadyBack, true, "0.31.7") {
		t.Error("a marker whose PrevVersion already matches the running version should not count as fresh")
	}
}

func TestWatchAutoRollbackNotice_NoNotice(t *testing.T) {
	t.Setenv("KEENETIC_XRAY_AUTOROLLBACK_NOTICE", filepath.Join(t.TempDir(), "none.json"))
	out := make(chan botcontrol.Event, 1)
	watchAutoRollbackNotice(context.Background(), out)
	if _, ok := <-out; ok {
		t.Error("no notice file -> no event, channel just closes")
	}
}

func TestWatchAutoRollbackNotice_SendsEventAndClearsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auto-rollback-notice.json")
	t.Setenv("KEENETIC_XRAY_AUTOROLLBACK_NOTICE", path)
	if err := writeAutoRollbackNotice("0.32.0", "0.31.7"); err != nil {
		t.Fatal(err)
	}

	out := make(chan botcontrol.Event, 1)
	watchAutoRollbackNotice(context.Background(), out)

	ev, ok := drainOne(t, out)
	if !ok || !strings.Contains(ev.Text, "0.32.0") || !strings.Contains(ev.Text, "0.31.7") {
		t.Errorf("want an event naming both versions, got %+v ok=%v", ev, ok)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("notice file should be removed once consumed")
	}
}

func TestWatchAutoRollbackNotice_MalformedFileIsSilentlyDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auto-rollback-notice.json")
	t.Setenv("KEENETIC_XRAY_AUTOROLLBACK_NOTICE", path)
	if err := os.WriteFile(path, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}

	out := make(chan botcontrol.Event, 1)
	watchAutoRollbackNotice(context.Background(), out)
	if _, ok := <-out; ok {
		t.Error("malformed notice -> no event")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("malformed notice file should still be removed, not reprocessed forever")
	}
}

func TestWatchPostUpdate_StaleMarkerTidiedSilently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(path, selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10",
		StartedAt: time.Now().Add(-30 * time.Minute),
	})
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateCooldown), probeOK, path, out, func(string, ...any) {})

	if _, ok := <-out; ok {
		t.Error("a stale marker should be tidied without an event")
	}
	if _, present := selfupdate.ReadMarker(path); present {
		t.Error("stale marker should be cleared")
	}
}

// The marker of an update is the only note of the version before it on a router
// whose version before kept no other. Too old to be watched, it is tidied away,
// but not what it says about the way back: the version that runs now has not
// been seen working.
func TestWatchPostUpdate_StaleMarkerLeavesTheWayBack(t *testing.T) {
	origArch := packageArch
	packageArch = func() (string, error) { return "", errors.New("not a router") } // so that nothing is noted of this build
	t.Cleanup(func() { packageArch = origArch })

	path := filepath.Join(t.TempDir(), "self-update.json")
	began := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
	stale := selfupdate.Marker{PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", SHA256: "feed", StartedAt: began}
	_ = selfupdate.WriteMarker(path, stale)
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateCooldown), probeFail, path, out, func(string, ...any) {})

	if _, present := selfupdate.ReadMarker(path); present {
		t.Error("stale marker should be cleared")
	}
	g, ok := selfupdate.ReadGood(selfupdate.GoodPath(path))
	if !ok || g.Version != "0.26.6" || g.IPKURL != stale.IPKURL || g.Arch != stale.Arch || g.SHA256 != "feed" {
		t.Fatalf("the way back = %+v ok=%v, want what the marker was leaving", g, ok)
	}

	// One that is noted already is not replaced by what an old marker says.
	_ = selfupdate.WriteMarker(path, selfupdate.Marker{PrevVersion: "0.1.0", IPKURL: "https://h/older.ipk", Arch: "aarch64-3.10", StartedAt: began})
	out = make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateCooldown), probeFail, path, out, func(string, ...any) {})
	if g, _ := selfupdate.ReadGood(selfupdate.GoodPath(path)); g.Version != "0.26.6" {
		t.Errorf("the way back = %+v, want the one that was noted left alone", g)
	}
}

// stubWatchdog replaces decideWatchdog's view of the system: alive and
// busy answer successive calls from the given sequences (the last value
// repeats), and the confirmation pause is recorded instead of slept.
func stubWatchdog(t *testing.T, alive, busy []bool) (slept *bool) {
	t.Helper()
	next := func(seq []bool) func() bool {
		i := 0
		return func() bool {
			v := seq[min(i, len(seq)-1)]
			i++
			return v
		}
	}
	origAlive, origBusy, origSleep := watchdogDaemonAlive, watchdogBusy, watchdogSleep
	t.Cleanup(func() { watchdogDaemonAlive, watchdogBusy, watchdogSleep = origAlive, origBusy, origSleep })
	var s bool
	watchdogDaemonAlive = next(alive)
	isBusy := next(busy)
	watchdogBusy = func() string {
		if isBusy() {
			return "opkg is running"
		}
		return ""
	}
	watchdogSleep = func(time.Duration) { s = true }
	return &s
}

// The bot replaces the core of a router with a tight flash in a detached shell
// that stops the daemon first (botcontrol.coreSwapScript). A daemon started in the
// middle of that by the watchdog left the router without any core (2026-12-26).
func TestPlannedDowntime_ACoreSwapCountsFromTheFirstMomentOfItsShell(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	if busy := plannedDowntime(); busy != "" {
		t.Skip("something of the kind is going on here:", busy)
	}
	// the shell has not got to the command yet
	swap := exec.Command("sh", "-c", "( sleep 30; '/opt/sbin/keenetic-xray' internal ensure-xray-core --flavor=lite; echo started ) >/dev/null 2>&1")
	if err := swap.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = swap.Process.Kill(); _ = swap.Wait() })
	if busy := plannedDowntime(); !strings.Contains(busy, "core") {
		t.Errorf("plannedDowntime = %q while the core is being replaced", busy)
	}
	origAlive := watchdogDaemonAlive
	t.Cleanup(func() { watchdogDaemonAlive = origAlive })
	watchdogDaemonAlive = func() bool { return false }
	for _, fresh := range []bool{false, true} {
		if got, why := decideWatchdog(fresh); got != watchdogLeaveAlone {
			t.Errorf("fresh marker %v: got %v (%s), want the daemon left alone", fresh, got, why)
		}
	}
}

// TestDecideWatchdog is N1 (2026-09-27 external review): the hook used
// to trust the cron script's "daemon down" -- which was always wrong,
// since the rc.func-based init script had no `status` -- and inside the
// rollback window after an update it rolled back a healthy new version.
func TestDecideWatchdog(t *testing.T) {
	cases := []struct {
		name       string
		alive      []bool
		busy       []bool
		fresh      bool
		want       watchdogAction
		wantPaused bool
	}{
		{"daemon actually running, fresh marker", []bool{true}, []bool{false}, true, watchdogLeaveAlone, false},
		{"daemon actually running, no marker", []bool{true}, []bool{false}, false, watchdogLeaveAlone, false},
		{"opkg mid-install", []bool{false}, []bool{true}, true, watchdogLeaveAlone, false},
		{"down, no marker: plain restart", []bool{false}, []bool{false}, false, watchdogStart, false},
		{"down twice with a fresh marker: rollback", []bool{false, false}, []bool{false}, true, watchdogRollback, true},
		{"came up while confirming", []bool{false, true}, []bool{false}, true, watchdogLeaveAlone, true},
		{"an install started while confirming", []bool{false, false}, []bool{false, true}, true, watchdogLeaveAlone, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			slept := stubWatchdog(t, c.alive, c.busy)
			got, why := decideWatchdog(c.fresh)
			if got != c.want {
				t.Errorf("got %v (%s), want %v", got, why, c.want)
			}
			if *slept != c.wantPaused {
				t.Errorf("paused to confirm = %v, want %v", *slept, c.wantPaused)
			}
		})
	}
}

// The way back that an old marker was leaving is written down before the
// marker is tidied away. Where it cannot be -- a flash that is full -- the
// marker is the only note of it, and stays for the next start.
func TestWatchPostUpdate_StaleMarkerStaysWhenTheWayBackCannotBeNoted(t *testing.T) {
	origArch := packageArch
	packageArch = func() (string, error) { return "", errors.New("not a router") }
	t.Cleanup(func() { packageArch = origArch })

	path := filepath.Join(t.TempDir(), "self-update.json")
	// A directory where the note would go: it can be neither read nor written.
	if err := os.Mkdir(selfupdate.GoodPath(path), 0o755); err != nil {
		t.Fatal(err)
	}
	began := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
	stale := selfupdate.Marker{PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", SHA256: "feed", StartedAt: began}
	_ = selfupdate.WriteMarker(path, stale)

	var logged []string
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateCooldown), probeFail, path, out, func(format string, a ...any) {
		logged = append(logged, fmt.Sprintf(format, a...))
	})
	if m, present := selfupdate.ReadMarker(path); !present || m.PrevVersion != "0.26.6" {
		t.Errorf("the marker: %+v, there %v; want it kept, it is the only way back", m, present)
	}
	if !strings.Contains(strings.Join(logged, "\n"), "путь отката на 0.26.6") {
		t.Errorf("nothing said about it: %q", logged)
	}
}
