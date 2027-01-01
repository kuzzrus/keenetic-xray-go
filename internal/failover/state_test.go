package failover

import (
	"context"
	"errors"
	"testing"
	"time"
)

var errProbe = errors.New("probe failed")

// fakeClock is a manually-advanced Clock for deterministic tests.
type fakeClock struct {
	now time.Time
}

func newFakeClock() *fakeClock               { return &fakeClock{now: time.Unix(0, 0)} }
func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

// fakeActions is a scriptable Actions implementation: tests mutate
// liveErr/isolatedErr directly between Tick calls to script a scenario,
// with no real process or network involved.
type fakeActions struct {
	liveErr     error
	isolatedErr error
	switchErr   error // returned by SwitchLiveTo; nil (default) = every switch succeeds
	pretestErr  error // returned by StartIsolatedPretest; nil (default) = it always comes up

	switchCalls   []Role
	startPretestN int
	stopPretestN  int

	// rotateResult is what RotateBackupCandidate returns; rotateCalls
	// counts how many times it was called. Defaults to false (pool
	// exhausted / nothing to rotate to) so a test that doesn't care about
	// this behaves like today: a backup failure just keeps retrying.
	rotateResult bool
	rotateCalls  int
}

func (f *fakeActions) ProbeLive(context.Context) error { return f.liveErr }
func (f *fakeActions) ProbeBoth(context.Context) (live, isolated error) {
	return f.liveErr, f.isolatedErr
}

func (f *fakeActions) RotateBackupCandidate() bool {
	f.rotateCalls++
	return f.rotateResult
}

func (f *fakeActions) SwitchLiveTo(_ context.Context, role Role) error {
	f.switchCalls = append(f.switchCalls, role)
	return f.switchErr
}

func (f *fakeActions) StartIsolatedPretest(context.Context) error {
	f.startPretestN++
	return f.pretestErr
}

func (f *fakeActions) StopIsolatedPretest(context.Context) error {
	f.stopPretestN++
	return nil
}

func testConfig() Config {
	return Config{
		FailuresRequired:          3,
		RecoverySuccessesRequired: 3,
		CooldownCycles:            2,
		RollbackBackoffSeconds:    300,
	}
}

func assertState(t *testing.T, m *Machine, want State) {
	t.Helper()
	if got := m.State(); got != want {
		t.Fatalf("state = %v, want %v", got, want)
	}
}

func TestMachine_StaysActivePrimaryWhileHealthy(t *testing.T) {
	actions := &fakeActions{}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateActivePrimary)

	for i := 0; i < 5; i++ {
		m.Tick(context.Background())
		assertState(t, m, StateActivePrimary)
	}
	if len(actions.switchCalls) != 0 {
		t.Errorf("switchCalls = %v, want none", actions.switchCalls)
	}
}

func TestMachine_NormalFailoverAndRecovery(t *testing.T) {
	actions := &fakeActions{}
	clock := newFakeClock()
	m := NewMachine(testConfig(), actions, clock, StateActivePrimary)
	ctx := context.Background()

	// Primary fails 3 times in a row -> switch to backup + start isolated
	// pretest, enter cooldown. First two failures alone must not switch.
	actions.liveErr = errProbe
	m.Tick(ctx)
	assertState(t, m, StateActivePrimary)
	m.Tick(ctx)
	assertState(t, m, StateActivePrimary)
	m.Tick(ctx)
	assertState(t, m, StateCooldown)

	if len(actions.switchCalls) != 1 || actions.switchCalls[0] != RoleBackup {
		t.Fatalf("switchCalls = %v, want [RoleBackup]", actions.switchCalls)
	}
	if actions.startPretestN != 1 {
		t.Fatalf("startPretestN = %d, want 1", actions.startPretestN)
	}

	// Cooldown lasts exactly CooldownCycles ticks.
	m.Tick(ctx)
	assertState(t, m, StateCooldown)
	m.Tick(ctx)
	assertState(t, m, StateTestingRecovery)

	// Isolated recovery test succeeds 3 times -> switch back to primary,
	// then confirm over the next tick -> cooldown -> ActivePrimary.
	actions.isolatedErr = nil
	actions.liveErr = nil
	m.Tick(ctx)
	assertState(t, m, StateTestingRecovery)
	m.Tick(ctx)
	assertState(t, m, StateTestingRecovery)
	m.Tick(ctx) // 3rd isolated success -> switch to primary, start confirming
	assertState(t, m, StateConfirmingRecovery)

	if len(actions.switchCalls) != 2 || actions.switchCalls[1] != RolePrimary {
		t.Fatalf("switchCalls = %v, want [RoleBackup, RolePrimary]", actions.switchCalls)
	}
	if actions.stopPretestN != 1 {
		t.Fatalf("stopPretestN = %d, want 1", actions.stopPretestN)
	}

	m.Tick(ctx) // confirmation probe succeeds -> cooldown
	assertState(t, m, StateCooldown)
	m.Tick(ctx)
	assertState(t, m, StateCooldown)
	m.Tick(ctx)
	assertState(t, m, StateActivePrimary)
}

// TestMachine_FailoverSwitchFailure_StaysActivePrimary is FAIL-02's
// regression test for tickActivePrimary: when the switch away from a
// known-bad primary itself fails, the state machine used to advance to
// TESTING_RECOVERY anyway -- Snapshot().LiveRole never lied (realActions
// only sets it after a successful Restart), but Snapshot().State did,
// telling the operator "testing a return to primary" while there was no
// working connection on either side. It must stay ACTIVE_PRIMARY instead.
func TestMachine_FailoverSwitchFailure_StaysActivePrimary(t *testing.T) {
	actions := &fakeActions{switchErr: errors.New("switch failed")}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateActivePrimary)
	ctx := context.Background()

	actions.liveErr = errProbe
	m.Tick(ctx) // failure 1
	m.Tick(ctx) // failure 2
	m.Tick(ctx) // failure 3 -> attempts the switch, which fails

	assertState(t, m, StateActivePrimary)
	if len(actions.switchCalls) != 1 || actions.switchCalls[0] != RoleBackup {
		t.Fatalf("switchCalls = %v, want exactly one attempted switch to RoleBackup", actions.switchCalls)
	}
	if actions.startPretestN != 0 {
		t.Errorf("startPretestN = %d, want 0 -- no pretest should start for a switch that never happened", actions.startPretestN)
	}

	// The failed attempt must not wedge future retries: once the counter
	// re-accumulates FailuresRequired failures, it tries again.
	actions.switchErr = nil
	m.Tick(ctx)
	m.Tick(ctx)
	m.Tick(ctx)
	assertState(t, m, StateCooldown)
	if len(actions.switchCalls) != 2 {
		t.Fatalf("switchCalls = %v, want a second attempt once failures re-accumulated", actions.switchCalls)
	}
}

// TestMachine_ConfirmingRecoveryRollbackFailure_StaysConfirming is
// FAIL-02's regression test for tickConfirmingRecovery: when the rollback
// switch to backup itself fails, the state machine used to claim
// ACTIVE_BACKUP (and arm the rollback backoff) regardless. Must stay
// CONFIRMING_RECOVERY and leave backoffUntil untouched instead.
func TestMachine_ConfirmingRecoveryRollbackFailure_StaysConfirming(t *testing.T) {
	actions := &fakeActions{switchErr: errors.New("switch failed")}
	clock := newFakeClock()
	m := NewMachine(testConfig(), actions, clock, StateConfirmingRecovery)
	ctx := context.Background()

	actions.liveErr = errProbe
	m.Tick(ctx) // failure 1
	m.Tick(ctx) // failure 2
	m.Tick(ctx) // failure 3 -> attempts the rollback switch, which fails

	assertState(t, m, StateConfirmingRecovery)
	if !m.backoffUntil.IsZero() {
		t.Errorf("backoffUntil = %v, want zero -- no backoff should arm for a rollback that never happened", m.backoffUntil)
	}
	if len(actions.switchCalls) != 1 || actions.switchCalls[0] != RoleBackup {
		t.Fatalf("switchCalls = %v, want exactly one attempted switch to RoleBackup", actions.switchCalls)
	}
}

// TestMachine_TestingRecoveryRotateSwitchFailure_StaysTestingRecovery is
// FAIL-02's regression test for tickTestingRecovery's rotate-and-switch
// path: when the switch to a newly-rotated backup candidate fails, the
// state machine used to enter a cooldown and return to TESTING_RECOVERY
// regardless (RotateBackupCandidate's own pool bookkeeping is separate
// and correctly stays marked "tried" either way). No cooldown should
// happen for a switch that never took effect.
// A pretest that could not be started is started again, tick after tick, until
// it is up. Nothing listens where primary is asked meanwhile, so without that
// the way back stayed closed for as long as backup held.
func TestMachine_TestingRecovery_StartsThePretestAgainUntilItIsUp(t *testing.T) {
	actions := &fakeActions{liveErr: errProbe, pretestErr: errProbe}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateActivePrimary)
	ctx := context.Background()

	for i := 0; i < 3; i++ { // primary fails: over to backup, and the pretest does not start
		m.Tick(ctx)
	}
	actions.liveErr, actions.isolatedErr = nil, errProbe
	for m.State() == StateCooldown {
		m.Tick(ctx)
	}
	assertState(t, m, StateTestingRecovery)
	if actions.startPretestN != 1 {
		t.Fatalf("startPretestN = %d before the first tick of TestingRecovery, want 1", actions.startPretestN)
	}

	m.Tick(ctx)
	m.Tick(ctx)
	assertState(t, m, StateTestingRecovery)
	if actions.startPretestN != 3 {
		t.Fatalf("startPretestN = %d after two ticks with the pretest down, want 3: one more try a tick", actions.startPretestN)
	}

	actions.pretestErr, actions.isolatedErr = nil, nil
	for i := 0; i < 3; i++ { // up at the first of them, and primary answers through it
		m.Tick(ctx)
	}
	assertState(t, m, StateConfirmingRecovery)
	if actions.startPretestN != 4 {
		t.Errorf("startPretestN = %d, want 4: once up, the pretest is left alone", actions.startPretestN)
	}
}

// An answer from where the pretest should be, while the pretest of this config
// has not come up, is the answer of an instance left from before: it was started
// for another primary. It must not count towards going back.
func TestMachine_TestingRecovery_AnAnswerWithThePretestDownDoesNotCount(t *testing.T) {
	actions := &fakeActions{pretestErr: errProbe}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()
	m.primaryReplaced() // as a reload with another primary does,
	m.startPretest(ctx) // and the pretest for it does not come up

	for i := 0; i < 5; i++ { // backup works, and "the pretest" answers every time
		m.Tick(ctx)
	}
	assertState(t, m, StateTestingRecovery)
	if len(actions.switchCalls) != 0 {
		t.Fatalf("switched %v on the word of a pretest that is not up", actions.switchCalls)
	}

	actions.pretestErr = nil
	for i := 0; i < 3; i++ {
		m.Tick(ctx)
	}
	assertState(t, m, StateConfirmingRecovery)
}

// The same with the primary as it was: the instance that answers is the one
// that tests it, and a config that cannot be written anew must not close the
// way back for good.
func TestMachine_TestingRecovery_ThePretestOfTheSamePrimaryStillCounts(t *testing.T) {
	actions := &fakeActions{pretestErr: errProbe}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()
	m.startPretest(ctx) // a reload that left the primary alone; its restart of the pretest fails

	for i := 0; i < 3; i++ {
		m.Tick(ctx)
	}
	assertState(t, m, StateConfirmingRecovery)
}

func TestMachine_TestingRecoveryRotateSwitchFailure_StaysTestingRecovery(t *testing.T) {
	actions := &fakeActions{switchErr: errors.New("switch failed"), rotateResult: true}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()

	actions.liveErr, actions.isolatedErr = errProbe, errProbe
	m.Tick(ctx) // failure 1
	m.Tick(ctx) // failure 2
	m.Tick(ctx) // failure 3 -> rotates, attempts the switch, which fails

	assertState(t, m, StateTestingRecovery) // never dipped into StateCooldown
	if actions.rotateCalls != 1 {
		t.Fatalf("rotateCalls = %d, want 1", actions.rotateCalls)
	}
	if len(actions.switchCalls) != 1 || actions.switchCalls[0] != RoleBackup {
		t.Fatalf("switchCalls = %v, want exactly one attempted switch to RoleBackup", actions.switchCalls)
	}
}

func TestMachine_FlapResistance_IsolatedFailureResetsCounter(t *testing.T) {
	actions := &fakeActions{}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()

	actions.isolatedErr = nil
	m.Tick(ctx) // success 1
	m.Tick(ctx) // success 2
	actions.isolatedErr = errProbe
	m.Tick(ctx) // failure -> resets the counter
	actions.isolatedErr = nil
	m.Tick(ctx) // success 1 (again)
	m.Tick(ctx) // success 2 (again)

	if len(actions.switchCalls) != 0 {
		t.Fatalf("switchCalls = %v, want none -- the failure should have reset the streak", actions.switchCalls)
	}
	assertState(t, m, StateTestingRecovery)

	m.Tick(ctx) // success 3 -> now switches
	if len(actions.switchCalls) != 1 {
		t.Fatalf("switchCalls = %v, want exactly 1 switch after 3 consecutive successes", actions.switchCalls)
	}
}

func TestMachine_FlapResistance_LiveFailureResetsCounter(t *testing.T) {
	actions := &fakeActions{}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateActivePrimary)
	ctx := context.Background()

	actions.liveErr = errProbe
	m.Tick(ctx) // failure 1
	m.Tick(ctx) // failure 2
	actions.liveErr = nil
	m.Tick(ctx) // success -> resets
	actions.liveErr = errProbe
	m.Tick(ctx) // failure 1 (again)
	m.Tick(ctx) // failure 2 (again)

	if len(actions.switchCalls) != 0 {
		t.Fatalf("switchCalls = %v, want none -- the intervening success should have reset the streak", actions.switchCalls)
	}

	m.Tick(ctx) // failure 3 -> now switches
	if len(actions.switchCalls) != 1 {
		t.Fatalf("switchCalls = %v, want exactly 1 switch", actions.switchCalls)
	}
}

// TestMachine_TestingRecovery_BackupFailureRotatesCandidate covers the
// new "backup itself is also unhealthy" path: before this, TestingRecovery
// never checked the live connection at all (only the isolated pretest
// testing primary's own recovery) -- see this project's own audit doc for
// how that gap was found.
func TestMachine_TestingRecovery_BackupFailureRotatesCandidate(t *testing.T) {
	actions := &fakeActions{rotateResult: true}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()

	actions.liveErr, actions.isolatedErr = errProbe, errProbe
	m.Tick(ctx) // failure 1
	assertState(t, m, StateTestingRecovery)
	m.Tick(ctx) // failure 2
	assertState(t, m, StateTestingRecovery)
	if actions.rotateCalls != 0 {
		t.Fatalf("rotateCalls = %d before the 3rd failure, want 0", actions.rotateCalls)
	}
	m.Tick(ctx) // failure 3 -> rotate, switch to the new candidate, cooldown
	if actions.rotateCalls != 1 {
		t.Fatalf("rotateCalls = %d, want 1", actions.rotateCalls)
	}
	if len(actions.switchCalls) != 1 || actions.switchCalls[0] != RoleBackup {
		t.Fatalf("switchCalls = %v, want [RoleBackup]", actions.switchCalls)
	}
	assertState(t, m, StateCooldown)
	m.Tick(ctx)
	assertState(t, m, StateCooldown)
	m.Tick(ctx)
	assertState(t, m, StateTestingRecovery)
}

// TestMachine_TestingRecovery_BackupFailureExhaustedPoolJustKeepsRetrying
// covers the other branch: no untried candidate left in the pool, and
// primary down as well. Nothing dramatic happens -- it just keeps asking
// both on the normal cadence, rather than looping forever calling
// SwitchLiveTo on a pool that's already exhausted.
func TestMachine_TestingRecovery_BackupFailureExhaustedPoolJustKeepsRetrying(t *testing.T) {
	actions := &fakeActions{rotateResult: false}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()

	actions.liveErr, actions.isolatedErr = errProbe, errProbe
	m.Tick(ctx)
	m.Tick(ctx)
	m.Tick(ctx) // 3rd failure -> tries to rotate, pool is exhausted

	if actions.rotateCalls != 1 {
		t.Fatalf("rotateCalls = %d, want 1", actions.rotateCalls)
	}
	if len(actions.switchCalls) != 0 {
		t.Fatalf("switchCalls = %v, want none -- an exhausted pool must not call SwitchLiveTo", actions.switchCalls)
	}
	assertState(t, m, StateTestingRecovery) // stayed put, no cooldown detour

	// The counter must have reset, not gotten stuck -- a 4th consecutive
	// failure right after must not immediately try to rotate again.
	m.Tick(ctx)
	if actions.rotateCalls != 1 {
		t.Fatalf("rotateCalls = %d after one more failure, want still 1 (counter should have reset)", actions.rotateCalls)
	}
}

// TestMachine_TestingRecovery_BackupFlapResistance mirrors the existing
// flap-resistance tests for the other counters: an intervening success
// must reset the streak, not let failures accumulate across it.
func TestMachine_TestingRecovery_BackupFlapResistance(t *testing.T) {
	actions := &fakeActions{rotateResult: true}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()

	actions.liveErr = errProbe
	actions.isolatedErr = errProbe // stay in TestingRecovery -- don't also trip the isolated-success path
	m.Tick(ctx)                    // failure 1
	m.Tick(ctx)                    // failure 2
	actions.liveErr = nil
	m.Tick(ctx) // success -> resets backupFailures
	actions.liveErr = errProbe
	m.Tick(ctx) // failure 1 (again)
	m.Tick(ctx) // failure 2 (again)

	if actions.rotateCalls != 0 {
		t.Fatalf("rotateCalls = %d, want 0 -- the intervening success should have reset the streak", actions.rotateCalls)
	}
	m.Tick(ctx) // failure 3 -> now rotates
	if actions.rotateCalls != 1 {
		t.Fatalf("rotateCalls = %d, want exactly 1", actions.rotateCalls)
	}
}

func TestMachine_RollbackOnFailedRecoveryConfirmation(t *testing.T) {
	actions := &fakeActions{}
	clock := newFakeClock()
	cfg := testConfig()
	m := NewMachine(cfg, actions, clock, StateTestingRecovery)
	ctx := context.Background()

	actions.isolatedErr = nil
	m.Tick(ctx)
	m.Tick(ctx)
	m.Tick(ctx) // 3rd isolated success -> switch to primary, start confirming
	assertState(t, m, StateConfirmingRecovery)

	actions.liveErr = errProbe // the post-switch confirmation will keep failing
	// Confirmation must fail FailuresRequired times in a row before rollback
	// -- a freshly restarted xray gets a few ticks to come up.
	m.Tick(ctx)
	assertState(t, m, StateConfirmingRecovery)
	m.Tick(ctx)
	assertState(t, m, StateConfirmingRecovery)
	m.Tick(ctx) // 3rd confirm failure -> rollback

	assertState(t, m, StateActiveBackup)
	if len(actions.switchCalls) != 2 {
		t.Fatalf("switchCalls = %v, want 2 (switch to primary, then rollback to backup)", actions.switchCalls)
	}
	if actions.switchCalls[0] != RolePrimary || actions.switchCalls[1] != RoleBackup {
		t.Fatalf("switchCalls = %v, want [RolePrimary, RoleBackup]", actions.switchCalls)
	}

	// Still within the rollback backoff -- must not retry yet even though
	// the isolated probe would now succeed.
	actions.isolatedErr = nil
	m.Tick(ctx)
	assertState(t, m, StateActiveBackup)

	// Advance the clock exactly past the backoff -> resumes recovery testing.
	clock.Advance(time.Duration(cfg.RollbackBackoffSeconds) * time.Second)
	m.Tick(ctx)
	assertState(t, m, StateTestingRecovery)
}

// TestMachine_ConfirmingRecovery_ToleratesStartupProbeFailures is the
// regression test for the recovery flap: a single live-probe failure
// right after the recovery switch (xray still starting) must NOT roll
// back. Only FailuresRequired in a row does.
func TestMachine_ConfirmingRecovery_ToleratesStartupProbeFailures(t *testing.T) {
	actions := &fakeActions{}
	m := NewMachine(testConfig(), actions, newFakeClock(), StateTestingRecovery)
	ctx := context.Background()

	actions.isolatedErr = nil
	m.Tick(ctx)
	m.Tick(ctx)
	m.Tick(ctx) // switch to primary -> CONFIRMING_RECOVERY
	assertState(t, m, StateConfirmingRecovery)

	// Two failed confirm probes (xray warming up), then it comes good.
	actions.liveErr = errProbe
	m.Tick(ctx)
	assertState(t, m, StateConfirmingRecovery)
	m.Tick(ctx)
	assertState(t, m, StateConfirmingRecovery)
	actions.liveErr = nil
	m.Tick(ctx) // confirm succeeds -> cooldown, no rollback
	assertState(t, m, StateCooldown)

	if len(actions.switchCalls) != 1 || actions.switchCalls[0] != RolePrimary {
		t.Fatalf("switchCalls = %v, want a single switch to primary (no rollback)", actions.switchCalls)
	}
}

func TestMachine_ZeroCooldownSkipsImmediately(t *testing.T) {
	actions := &fakeActions{}
	cfg := testConfig()
	cfg.CooldownCycles = 0
	m := NewMachine(cfg, actions, newFakeClock(), StateActivePrimary)
	ctx := context.Background()

	actions.liveErr = errProbe
	m.Tick(ctx)
	m.Tick(ctx)
	m.Tick(ctx) // 3rd failure -> switch, cooldown of 0 ticks -> straight through

	assertState(t, m, StateTestingRecovery)
}

func TestState_String(t *testing.T) {
	cases := map[State]string{
		StateActivePrimary:      "ACTIVE_PRIMARY",
		StateActiveBackup:       "ACTIVE_BACKUP",
		StateTestingRecovery:    "TESTING_RECOVERY",
		StateCooldown:           "COOLDOWN",
		StateConfirmingRecovery: "CONFIRMING_RECOVERY",
		State(99):               "UNKNOWN",
	}
	for state, want := range cases {
		if got := state.String(); got != want {
			t.Errorf("State(%d).String() = %q, want %q", state, got, want)
		}
	}
}

func TestRole_String(t *testing.T) {
	if RolePrimary.String() != "primary" {
		t.Errorf("RolePrimary.String() = %q, want \"primary\"", RolePrimary.String())
	}
	if RoleBackup.String() != "backup" {
		t.Errorf("RoleBackup.String() = %q, want \"backup\"", RoleBackup.String())
	}
}
