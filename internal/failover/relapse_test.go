package failover

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// world is a primary and a backup that are up or down as a test says, and a
// Machine ticked every ten seconds in between. Rotation puts the next one of
// spares in backup's place.
type world struct {
	t     *testing.T
	m     *Machine
	clock *fakeClock

	primaryUp, backupUp bool
	spares              []bool

	live     Role
	pretest  bool
	switches int
}

func newWorld(t *testing.T, cfg Config) *world {
	w := &world{t: t, clock: newFakeClock(), primaryUp: true, backupUp: true}
	w.m = NewMachine(cfg, w, w.clock, StateActivePrimary)
	return w
}

func answer(up bool) error {
	if up {
		return nil
	}
	return errProbe
}

func (w *world) ProbeLive(context.Context) error {
	if w.live == RoleBackup {
		return answer(w.backupUp)
	}
	return answer(w.primaryUp)
}

func (w *world) ProbeBoth(ctx context.Context) (live, isolated error) {
	return w.ProbeLive(ctx), answer(w.pretest && w.primaryUp)
}

func (w *world) SwitchLiveTo(_ context.Context, role Role) error {
	w.live = role
	w.switches++
	return nil
}

func (w *world) StartIsolatedPretest(context.Context) error { w.pretest = true; return nil }
func (w *world) StopIsolatedPretest(context.Context) error  { w.pretest = false; return nil }

func (w *world) RotateBackupCandidate() bool {
	if len(w.spares) == 0 {
		return false
	}
	w.backupUp, w.spares = w.spares[0], w.spares[1:]
	return true
}

func (w *world) tick() {
	w.clock.Advance(10 * time.Second)
	w.m.Tick(context.Background())
}

func (w *world) run(d time.Duration) {
	for end := w.clock.Now().Add(d); w.clock.Now().Before(end); {
		w.tick()
	}
}

// until ticks until cond holds and returns how long that took.
func (w *world) until(what string, cond func() bool) time.Duration {
	w.t.Helper()
	start := w.clock.Now()
	for !cond() {
		if w.clock.Now().Sub(start) > 3*time.Hour {
			w.t.Fatalf("still not after 3 h: %s (state %s, live on %s)", what, w.m.State(), w.live)
		}
		w.tick()
	}
	return w.clock.Now().Sub(start)
}

func (w *world) onBackup() bool { return w.live == RoleBackup }
func (w *world) settled() bool  { return w.m.State() == StateActivePrimary }

// outage takes primary down for as long as it takes to be left, and returns how
// long production stays on backup.
func (w *world) outage() time.Duration {
	w.t.Helper()
	w.primaryUp = false
	w.until("backup carries the traffic", w.onBackup)
	w.primaryUp = true
	d := w.until("primary carries it again", func() bool { return !w.onBackup() })
	w.until("the return is confirmed", w.settled)
	return d
}

func wantBetween(t *testing.T, what string, got, low, high time.Duration) {
	t.Helper()
	if got < low || got > high {
		t.Errorf("%s: %s on backup, want %s to %s", what, got, low, high)
	}
}

// A server under attack: it drops out every few minutes, for hours. Each return
// to it used to come 50 seconds after it was left, and each costs all open
// connections.
func TestMachine_PrimaryThatKeepsFailingGetsItsNextChanceLater(t *testing.T) {
	const m = time.Minute
	w := newWorld(t, testConfig())
	wantBetween(t, "first outage", w.outage(), 0, m)
	for i, want := range []time.Duration{5 * m, 10 * m, 20 * m, 20 * m, 20 * m} {
		w.run(7 * m)
		wantBetween(t, []string{"2nd", "3rd", "4th", "5th", "6th"}[i], w.outage(), want, want+m)
	}

	// An hour without trouble, and an outage is the first one again.
	w.run(time.Hour)
	wantBetween(t, "after a quiet hour", w.outage(), 0, m)
}

func TestMachine_NoSecondXrayDuringTheWait(t *testing.T) {
	w := newWorld(t, testConfig())
	w.outage()
	w.primaryUp = false
	w.until("backup carries the traffic", w.onBackup)
	w.primaryUp = true
	for w.m.State() != StateTestingRecovery {
		if w.pretest {
			t.Fatal("the pretest instance runs although nobody asks it")
		}
		w.tick()
	}
	if !w.pretest {
		t.Error("recovery testing without a pretest instance")
	}
}

// A primary that fails its confirmation is one that failed soon after a return.
func TestMachine_FailedConfirmationsLengthenTheWait(t *testing.T) {
	w := newWorld(t, testConfig())
	w.primaryUp = false
	w.until("backup carries the traffic", w.onBackup)
	for _, want := range []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 20 * time.Minute} {
		w.primaryUp = true
		w.until("primary is tried", func() bool { return w.m.State() == StateConfirmingRecovery })
		w.primaryUp = false
		w.until("rolled back", w.onBackup)
		if got := w.m.waitLeft(); got != want {
			t.Errorf("wait after a failed confirmation = %s, want %s", got, want)
		}
	}
}

func TestMachine_ZeroBackoffTurnsTheWaitOff(t *testing.T) {
	cfg := testConfig()
	cfg.RollbackBackoffSeconds = 0
	w := newWorld(t, cfg)
	for range 4 {
		wantBetween(t, "outage", w.outage(), 0, time.Minute)
	}
}

// One minute without primary and a backup that is dead for good: production used
// to stay on the dead one for ever, because primary was only asked after backup
// had answered.
func TestMachine_DeadBackup_PrimaryIsTheWayOut(t *testing.T) {
	w := newWorld(t, testConfig())
	w.backupUp = false
	wantBetween(t, "first outage", w.outage(), 0, time.Minute)
	// The second one comes with a wait, and there is nothing to wait on.
	w.run(5 * time.Minute)
	wantBetween(t, "second outage", w.outage(), 0, 2*time.Minute)
}

func waitingOnBackup(t *testing.T) *world {
	t.Helper()
	w := newWorld(t, testConfig())
	w.outage()
	w.primaryUp = false
	w.until("backup carries the traffic", w.onBackup)
	w.primaryUp = true
	w.until("waiting", func() bool { return w.m.State() == StateActiveBackup })
	return w
}

func TestMachine_BackupDiesDuringTheWait(t *testing.T) {
	t.Run("nothing to replace it", func(t *testing.T) {
		w := waitingOnBackup(t)
		w.backupUp = false
		if d := w.until("back on primary", func() bool { return !w.onBackup() }); d > 90*time.Second {
			t.Errorf("a dead tunnel for %s with a primary that works", d)
		}
		if w.pretest {
			t.Error("the pretest instance was left running")
		}
		if w.m.waiting() {
			t.Error("on primary, and still waiting for it")
		}
	})
	t.Run("another one from the pool", func(t *testing.T) {
		w := waitingOnBackup(t)
		w.primaryUp = false
		w.backupUp, w.spares = false, []bool{true}
		w.until("the other one is taken", func() bool { return w.backupUp })
		w.primaryUp = true
		w.until("waiting again", func() bool { return w.m.State() == StateActiveBackup })
		if w.pretest {
			t.Error("the pretest instance was left running")
		}
		if !w.m.waiting() {
			t.Error("the rest of the wait is gone, although backup works again")
		}
	})
	t.Run("only for a moment", func(t *testing.T) {
		w := waitingOnBackup(t)
		left := w.m.waitLeft()
		w.backupUp = false
		took := w.until("tested early", func() bool { return w.m.State() == StateTestingRecovery })
		w.backupUp = true
		w.tick()
		assertState(t, w.m, StateActiveBackup)
		if got, want := w.m.waitLeft(), left-took-10*time.Second; got != want {
			t.Errorf("wait left = %s, want the rest of the old one, %s", got, want)
		}
	})
}

func TestMachine_OperatorAndTheWait(t *testing.T) {
	const m = time.Minute
	t.Run("primary: now, and counted anew", func(t *testing.T) {
		w := waitingOnBackup(t)
		_ = w.SwitchLiveTo(context.Background(), RolePrimary)
		w.m.forcePrimary()
		if w.m.waiting() {
			t.Error("still waiting after an explicit switch to primary")
		}
		wantBetween(t, "next outage", w.outage(), 0, m)
	})
	t.Run("backup: never shorter than what is left", func(t *testing.T) {
		w := waitingOnBackup(t)
		w.m.startWait(17 * m)
		w.m.forceBackup()
		if got := w.m.waitLeft(); got != 17*m {
			t.Errorf("wait after a switch to backup = %s, want the 17m that were left", got)
		}
		w.m.startWait(m)
		w.m.forceBackup()
		if got := w.m.waitLeft(); got != 5*m {
			t.Errorf("wait after a switch to backup = %s, want 5m", got)
		}
	})
	t.Run("backup: old outages are over", func(t *testing.T) {
		w := newWorld(t, testConfig())
		w.outage()
		w.outage()
		w.run(2 * time.Hour)
		_ = w.SwitchLiveTo(context.Background(), RoleBackup)
		w.m.forceBackup()
		if w.m.relapses != 0 {
			t.Errorf("relapses = %d two hours after the last outage, want 0", w.m.relapses)
		}
	})
	t.Run("another server as primary", func(t *testing.T) {
		w := waitingOnBackup(t)
		w.m.primaryReplaced()
		if d := w.until("on the new primary", func() bool { return !w.onBackup() }); d > m {
			t.Errorf("the new primary had to wait %s for the outages of the old one", d)
		}

		w = newWorld(t, testConfig())
		_ = w.SwitchLiveTo(context.Background(), RoleBackup)
		w.m.forceBackup()
		w.m.primaryReplaced()
		if !w.m.waiting() {
			t.Error("the operator's own switch to backup was undone")
		}
	})
}

// runDaemon is a Daemon on a fake xray that never switches by itself.
func runDaemon(t *testing.T, profiles ...config.Profile) (*Daemon, Paths, context.Context) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = profiles
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	cfg.Failover.CheckIntervalSeconds = 60
	cfg.Failover.FailuresRequired = 1 << 30
	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runErr:
		case <-time.After(20 * time.Second):
			t.Error("Run did not return after ctx cancellation")
		}
	})
	return d, paths, ctx
}

// A provider whose server is under attack gives it a new address, and the
// subscription brings that to the router. The pretest instance used to go on
// asking the old one, so production never came back from backup.
func TestDaemon_ReloadConfig_TestsTheNewPrimary(t *testing.T) {
	d, paths, ctx := runDaemon(t, poolProfile("p", "old-primary"), poolProfile("b", "backup"))
	d.do(ctx, func(ctx context.Context) {
		_ = d.actions.SwitchLiveTo(ctx, RoleBackup)
		_ = d.actions.StartIsolatedPretest(ctx)
		d.machine.state = StateTestingRecovery
		d.machine.relapses, d.machine.isolatedSuccesses = 3, 2
		d.machine.startWait(20 * time.Minute)
	})
	pretestConfig := func() string {
		data, err := os.ReadFile(paths.PretestConfig)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if !strings.Contains(pretestConfig(), "old-primary.invalid") {
		t.Fatal("test invariant broken: the pretest instance does not ask the old primary")
	}
	reload := func(primary config.Profile) (wait time.Duration, successes int) {
		fresh := config.Default()
		fresh.Profiles = []config.Profile{primary, poolProfile("b", "backup")}
		fresh.PrimaryIndex, fresh.BackupIndex = 0, 1
		fresh.Failover = d.cfg.Failover
		if !d.ReloadConfig(ctx, fresh) {
			t.Fatal("ReloadConfig reported the daemon not running")
		}
		d.do(ctx, func(context.Context) { wait, successes = d.machine.waitLeft(), d.machine.isolatedSuccesses })
		return wait, successes
	}

	// The same server under another name: its outages still count.
	renamed := poolProfile("p", "old-primary")
	renamed.Remark = "renamed"
	if wait, _ := reload(renamed); wait == 0 {
		t.Error("a new name for primary ended the wait")
	}

	wait, successes := reload(poolProfile("p", "new-primary"))
	if !strings.Contains(pretestConfig(), "new-primary.invalid") {
		t.Error("the pretest instance still asks the old primary")
	}
	if wait != 0 {
		t.Errorf("the new primary has to wait %s because of the old one", wait)
	}
	if successes != 0 {
		t.Errorf("%d good answers of the old primary count for the new one", successes)
	}
}

func TestDaemon_ReloadConfig_StartsNoPretest(t *testing.T) {
	d, _, ctx := runDaemon(t, poolProfile("p", "primary"), poolProfile("b", "backup"))
	fresh := *d.cfg
	if !d.ReloadConfig(ctx, &fresh) {
		t.Fatal("ReloadConfig reported the daemon not running")
	}
	d.do(ctx, func(context.Context) {
		if d.actions.pretest != nil {
			t.Error("a reload on primary started a pretest instance")
		}
	})
}

func TestDaemon_ForceSwitch_ToBackup_ShowsTheWait(t *testing.T) {
	d, _, ctx := runDaemon(t, poolProfile("p", "primary"), poolProfile("b", "backup"))
	d.do(ctx, func(ctx context.Context) { _ = d.actions.StartIsolatedPretest(ctx) })
	before := time.Now()
	if err := d.ForceSwitch(ctx, RoleBackup); err != nil {
		t.Fatal(err)
	}
	s, ok := d.Snapshot(ctx)
	if !ok {
		t.Fatal("no snapshot")
	}
	if s.Wait <= 4*time.Minute || s.Wait > 5*time.Minute || s.Relapses != 0 {
		t.Errorf("Wait = %s, Relapses = %d, want 5m and 0", s.Wait, s.Relapses)
	}
	if s.LeftPrimaryAt.Before(before) {
		t.Errorf("LeftPrimaryAt = %s, want the time of the switch", s.LeftPrimaryAt)
	}
	d.do(ctx, func(context.Context) {
		if d.actions.pretest != nil {
			t.Error("the pretest instance runs on during the wait")
		}
	})

	if err := d.ForceSwitch(ctx, RolePrimary); err != nil {
		t.Fatal(err)
	}
	if s, _ = d.Snapshot(ctx); s.Wait != 0 || !s.LeftPrimaryAt.IsZero() {
		t.Errorf("on primary: Wait = %s, LeftPrimaryAt = %s, want neither", s.Wait, s.LeftPrimaryAt)
	}
}

func TestDaemon_EventsCarryTheWait(t *testing.T) {
	a := newRealActions(Paths{}, config.Default())
	d := &Daemon{actions: a, machine: NewMachine(testConfig(), a, newFakeClock(), StateActivePrimary), events: make(chan Event, 1)}
	d.machine.onTransition = d.recordTransition
	d.machine.relapses = 1
	d.machine.returnedAt = d.machine.clock.Now()
	d.machine.primaryLost()
	d.machine.enterCooldown(StateActiveBackup)
	if ev := <-d.events; ev.Wait != 10*time.Minute || ev.From != StateActivePrimary {
		t.Errorf("event = %+v, want the wait of 10m with it", ev)
	}
	if tr := d.transitions[0]; tr.Wait != 10*time.Minute {
		t.Errorf("transition = %+v, want the wait of 10m with it", tr)
	}
}

func TestRotateBackupCandidate_SaysOnceThatThereIsNoOther(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{poolProfile("p", "primary"), poolProfile("b", "backup")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	a := newRealActions(Paths{}, cfg)
	said := 0
	a.OnBackupRotate = func(_, to *config.Profile) {
		if to == nil {
			said++
		}
	}
	for range 5 {
		a.RotateBackupCandidate()
	}
	if said != 1 {
		t.Errorf("said %d times that there is nothing to replace backup, want once", said)
	}
	a.recordProbe(probeResult(true, time.Now(), nil)) // it answers again, and dies again
	a.RotateBackupCandidate()
	if said != 2 {
		t.Errorf("said %d times after backup had come back in between, want twice", said)
	}
	a.endBackupEpisode()
	a.RotateBackupCandidate()
	if said != 3 {
		t.Errorf("said %d times after a new episode, want three times", said)
	}
}

// fakeSOCKS is a SOCKS5 proxy that never says a word, or one through which every
// request is answered with a 204.
func fakeSOCKS(t *testing.T, answers bool) (port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if answers {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					buf := make([]byte, 1024)
					for _, reply := range []string{"\x05\x00", "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00", "HTTP/1.1 204 No Content\r\n\r\n"} {
						if _, err := c.Read(buf); err != nil {
							return
						}
						_, _ = c.Write([]byte(reply))
					}
				}()
			}
		}()
	}
	return l.Addr().(*net.TCPAddr).Port
}

// One that hangs takes all the time a check has, and must not take it from the
// other one: neither a dead backup from a primary that works, nor the reverse.
func TestRealActions_ProbeBoth_AtTheSameTime(t *testing.T) {
	for _, c := range []struct{ live, isolated bool }{{false, true}, {true, false}, {false, false}} {
		cfg := config.Default()
		cfg.Failover.SOCKSPort, cfg.Failover.PretestPort = fakeSOCKS(t, c.live), fakeSOCKS(t, c.isolated)
		cfg.Failover.CheckIntervalSeconds = 1
		cfg.Failover.HealthCheckURL, cfg.Failover.HealthCheckFallbackURLs = "http://probe.invalid/", nil
		a := newRealActions(Paths{}, cfg)

		start := time.Now()
		live, isolated := a.ProbeBoth(context.Background())
		if (live == nil) != c.live || (isolated == nil) != c.isolated {
			t.Errorf("live answers %v, isolated answers %v: got %v and %v", c.live, c.isolated, live, isolated)
		}
		if took := time.Since(start); took > 1700*time.Millisecond {
			t.Errorf("took %s, want about one check interval (1 s) for both", took)
		}
		if len(a.probes) != 2 || a.probes[0].Live || !a.probes[1].Live {
			t.Errorf("recorded %+v, want the isolated result and then the live one", a.probes)
		}
	}
}
