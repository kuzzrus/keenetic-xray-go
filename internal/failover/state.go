// Package failover implements the primary/backup VLESS failover state
// machine: fail away from primary on 3 consecutive live-probe failures,
// and fail back only after 3 consecutive successes against an isolated,
// zero-risk pretest instance plus a live confirmation check. A primary
// that keeps failing soon after each return gets its next chance later
// every time (see Machine.primaryLost). While backup itself is carrying
// traffic, its own live health is checked too (not just primary's
// recovery) -- FailuresRequired consecutive failures there rotate to a
// different pool candidate instead of just sitting on a dead connection,
// see realActions.RotateBackupCandidate.
package failover

import (
	"context"
	"errors"
	"time"
)

// Role identifies which configured profile is meant.
type Role int

const (
	RolePrimary Role = iota
	RoleBackup
)

func (r Role) String() string {
	if r == RoleBackup {
		return "backup"
	}
	return "primary"
}

// State names the failover daemon's current phase.
type State int

const (
	// StateActivePrimary: primary is live; probing it directly.
	StateActivePrimary State = iota
	// StateActiveBackup: backup is live and primary is left alone until
	// backoffUntil: it failed again soon after a return, or right in the
	// confirmation of one, or the operator switched to backup. The wait is
	// only worth it on a backup that works, so that one is probed here every
	// tick; once it fails too, recovery testing starts early.
	StateActiveBackup
	// StateTestingRecovery: backup is live -- its own health is probed
	// every tick, same as primary's while ActivePrimary -- and an
	// isolated throwaway instance is separately probing primary's
	// recovery in the background.
	StateTestingRecovery
	// StateCooldown: transient, entered right after any switch; no new
	// switch is evaluated until it elapses.
	StateCooldown
	// StateConfirmingRecovery: production was just switched back to primary
	// after the isolated pretest passed. The live proxy is probed over the
	// next few ticks -- NOT immediately in the switching tick, which would
	// race the freshly-restarted xray process and cause a false rollback.
	// Rolls back to backup only after FailuresRequired consecutive live
	// failures here.
	StateConfirmingRecovery
)

func (s State) String() string {
	switch s {
	case StateActivePrimary:
		return "ACTIVE_PRIMARY"
	case StateActiveBackup:
		return "ACTIVE_BACKUP"
	case StateTestingRecovery:
		return "TESTING_RECOVERY"
	case StateCooldown:
		return "COOLDOWN"
	case StateConfirmingRecovery:
		return "CONFIRMING_RECOVERY"
	default:
		return "UNKNOWN"
	}
}

// Actions is everything the state machine needs the outside world to do.
// The machine itself never touches a process or the network directly --
// that's what keeps it deterministically unit-testable with a fake.
type Actions interface {
	// ProbeLive runs one health check against the currently-live production proxy.
	ProbeLive(ctx context.Context) error
	// ProbeBoth runs one health check against the live production proxy and,
	// at the same time, one against the isolated recovery-pretest instance.
	ProbeBoth(ctx context.Context) (live, isolated error)
	// SwitchLiveTo points the production proxy at the given profile and restarts it.
	SwitchLiveTo(ctx context.Context, role Role) error
	// StartIsolatedPretest brings up the throwaway instance that tests primary.
	StartIsolatedPretest(ctx context.Context) error
	// StopIsolatedPretest tears the throwaway instance down.
	StopIsolatedPretest(ctx context.Context) error
	// RotateBackupCandidate is called when the live backup connection
	// itself has failed FailuresRequired consecutive checks while backup
	// is the one carrying traffic -- picks a different profile from the
	// configured pool that hasn't been tried yet this episode, for the
	// next SwitchLiveTo(RoleBackup) to use instead of the configured
	// backup. Ephemeral: never persisted, and reset the moment primary
	// recovers or the operator/config takes explicit action (see
	// realActions' own doc comment). Returns false once every pool
	// candidate has already been tried, so the caller knows there's
	// nothing left to switch to.
	RotateBackupCandidate() bool
}

// Clock abstracts time so tests can control it deterministically.
type Clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// Config is the subset of config.FailoverConfig the state machine needs.
// Defined locally (rather than importing internal/config) so this package
// stays a leaf with no dependency on the config package's persistence
// concerns -- callers pass the numbers straight out of a loaded Config.
type Config struct {
	FailuresRequired          int
	RecoverySuccessesRequired int
	CooldownCycles            int
	RollbackBackoffSeconds    int
}

// relapseWindow is how soon after coming back to primary the next outage
// still belongs to the same trouble: a server under attack drops out every
// few minutes, for hours.
const relapseWindow = time.Hour

// maxWaitDoublings caps the wait for such a primary at four times
// RollbackBackoffSeconds: 5, 10, and then 20 minutes every time by default.
const maxWaitDoublings = 2

// Machine is the failover state machine. It holds no goroutine or timer of
// its own; a driver (Daemon, in daemon.go) calls Tick once per health-check
// interval.
type Machine struct {
	cfg     Config
	actions Actions
	clock   Clock

	state State

	consecutiveFailures int       // ActivePrimary: consecutive live-probe failures
	isolatedSuccesses   int       // TestingRecovery: consecutive isolated-probe successes
	pretestDown         bool      // TestingRecovery: the instance that tests primary could not be started, see startPretest
	pretestOld          bool      // the primary has been replaced since a pretest last came up: one still running tests the old
	backupFailures      int       // ActiveBackup, TestingRecovery: consecutive live-probe failures against whatever's currently playing backup
	confirmFailures     int       // ConfirmingRecovery: consecutive live-probe failures since the recovery switch
	cooldownRemaining   int       // Cooldown: ticks left
	cooldownNext        State     // Cooldown: state to enter once it elapses
	backoffUntil        time.Time // on backup: leave primary alone until then, as long as backup works
	returnedAt          time.Time // when production last came back to primary by itself; zero after an operator's switch to it
	relapses            int       // how often in a row primary failed again within relapseWindow of a return

	onTransition func(from, to State) // nil, or a sink for state changes (Daemon records history + emits events); also used by tests
}

// NewMachine builds a Machine starting in the given state. A nil clock
// uses the real wall clock.
func NewMachine(cfg Config, actions Actions, clock Clock, initial State) *Machine {
	if clock == nil {
		clock = realClock{}
	}
	return &Machine{cfg: cfg, actions: actions, clock: clock, state: initial}
}

// State returns the machine's current phase.
func (m *Machine) State() State { return m.state }

// Tick evaluates one health-check interval's worth of state machine logic.
func (m *Machine) Tick(ctx context.Context) {
	switch m.state {
	case StateActivePrimary:
		m.tickActivePrimary(ctx)
	case StateActiveBackup:
		m.tickActiveBackup(ctx)
	case StateTestingRecovery:
		m.tickTestingRecovery(ctx)
	case StateConfirmingRecovery:
		m.tickConfirmingRecovery(ctx)
	case StateCooldown:
		m.tickCooldown()
	}
}

func (m *Machine) tickActivePrimary(ctx context.Context) {
	if err := m.actions.ProbeLive(ctx); err != nil {
		m.consecutiveFailures++
		if m.consecutiveFailures < m.cfg.FailuresRequired {
			return
		}
		// No pre-test on this direction, deliberately: we're leaving a
		// known-bad path, so a pre-test would only double detection
		// latency for no safety benefit.
		m.consecutiveFailures = 0
		if err := m.actions.SwitchLiveTo(ctx, RoleBackup); err != nil {
			// FAIL-02: don't advance the state machine past a switch that
			// didn't actually happen. Snapshot().LiveRole never lied here
			// (realActions only sets it after a successful Restart), but
			// Snapshot().State used to move to TESTING_RECOVERY
			// regardless -- telling the operator "testing a return to
			// primary" while there was, in fact, no working connection on
			// either side (primary just failed FailuresRequired checks;
			// the switch away from it also failed). Stay in
			// ActivePrimary and let the normal failure-counting retry the
			// switch once FailuresRequired probes fail again -- same
			// "couldn't even switch, try again next tick" shape
			// tickTestingRecovery's own SwitchLiveTo(RolePrimary) call
			// below already uses.
			return
		}
		m.primaryLost()
		if m.waiting() {
			m.enterCooldown(StateActiveBackup)
			return
		}
		m.startPretest(ctx)
		m.enterCooldown(StateTestingRecovery)
		return
	}
	m.consecutiveFailures = 0
}

func (m *Machine) tickActiveBackup(ctx context.Context) {
	if m.waiting() {
		if err := m.actions.ProbeLive(ctx); err == nil {
			m.backupFailures = 0
			return
		}
		m.backupFailures++
		if m.backupFailures < m.cfg.FailuresRequired {
			return
		}
		// Backup is down as well. backupFailures stays as it is, so the
		// next failure in TestingRecovery already looks for another one.
	}
	m.startPretest(ctx)
	m.isolatedSuccesses = 0
	m.transitionTo(StateTestingRecovery)
}

var errPretestDown = errors.New("the pretest instance is not up")

// startPretest starts the instance that primary is tested through, and notes
// whether it came up. When it did not -- its config could not be written, the
// naive sidecar would not start -- nothing listens where TestingRecovery asks,
// and every answer is "primary is still down". The error used to be dropped,
// and as long as backup held nothing started the instance again: production
// stayed on backup with primary long back. tickTestingRecovery now tries again
// on every tick until it is up.
func (m *Machine) startPretest(ctx context.Context) {
	m.pretestDown = m.actions.StartIsolatedPretest(ctx) != nil
	if !m.pretestDown {
		m.pretestOld = false
	}
}

func (m *Machine) tickTestingRecovery(ctx context.Context) {
	// Backup is what's actually carrying traffic right now -- check it's
	// still alive, independent of whether primary has recovered. And the
	// other way round: a primary that answers is the way out of a dead
	// backup, so it has to be asked then as well.
	if m.pretestDown {
		m.startPretest(ctx) // see there; if it is up now, the probe below may still be too early for it
	}
	live, isolated := m.actions.ProbeBoth(ctx)
	if m.pretestDown && m.pretestOld && isolated == nil {
		// Something answers where the pretest should be, and it is the one
		// started for the primary of before a reload: the config for the new
		// primary could not be written, and the old instance was left
		// running. Its answers say nothing of the server production would be
		// switched to. With the primary the same, they still do.
		isolated = errPretestDown
	}

	if live != nil {
		m.backupFailures++
	} else {
		m.backupFailures = 0
		if m.waiting() {
			// Here before the time only because backup had failed. It works
			// again, or another one from the pool does.
			_ = m.actions.StopIsolatedPretest(ctx)
			m.transitionTo(StateActiveBackup)
			return
		}
	}

	if isolated != nil {
		m.isolatedSuccesses = 0
	} else {
		m.isolatedSuccesses++
	}
	if m.isolatedSuccesses >= m.cfg.RecoverySuccessesRequired {
		m.isolatedSuccesses = 0
		if err := m.actions.SwitchLiveTo(ctx, RolePrimary); err != nil {
			return // couldn't even switch; try again next tick
		}
		_ = m.actions.StopIsolatedPretest(ctx)
		m.backoffUntil = time.Time{}

		// Don't probe the live proxy in this same tick: xray was just
		// restarted onto the primary config and isn't necessarily accepting
		// connections yet. Confirm over the next few ticks instead.
		m.confirmFailures = 0
		m.transitionTo(StateConfirmingRecovery)
		return
	}

	// Unlike ActivePrimary's equivalent check, a failure of backup doesn't
	// just count and wait: once it hits FailuresRequired, there's somewhere
	// useful to go (a different pool candidate, if one hasn't been tried yet
	// this episode) rather than only ever retrying the same connection that
	// just failed.
	if m.backupFailures < m.cfg.FailuresRequired {
		return
	}
	m.backupFailures = 0
	if m.actions.RotateBackupCandidate() {
		if err := m.actions.SwitchLiveTo(ctx, RoleBackup); err != nil {
			// FAIL-02: RotateBackupCandidate already marked this
			// candidate tried regardless (its own bookkeeping, a
			// separate concern), but don't spend a cooldown cycle
			// on a switch that didn't happen -- stay in
			// TestingRecovery (already the current state, so
			// nothing here was misreported) and let backupFailures
			// (already reset above) accumulate again naturally.
			return
		}
		m.enterCooldown(StateTestingRecovery)
	}
	// Pool exhausted (or nothing to rotate to): RotateBackupCandidate
	// already reported that on its own (see realActions.OnBackupRotate) --
	// nothing left to do here but keep asking both on the normal cadence.
}

func (m *Machine) tickConfirmingRecovery(ctx context.Context) {
	if err := m.actions.ProbeLive(ctx); err != nil {
		m.confirmFailures++
		if m.confirmFailures < m.cfg.FailuresRequired {
			return // still settling -- give it another tick
		}
		// Primary really isn't holding. A known-good backup beats a
		// flapping primary; roll back and back off before retrying.
		m.confirmFailures = 0
		if err := m.actions.SwitchLiveTo(ctx, RoleBackup); err != nil {
			// FAIL-02: same reasoning as tickActivePrimary's own switch
			// above -- don't claim ACTIVE_BACKUP (and arm the rollback
			// backoff) if the switch didn't actually happen. Stay in
			// ConfirmingRecovery; the next FailuresRequired failures
			// retry.
			return
		}
		m.relapses++
		m.startWait(m.relapseWait())
		m.transitionTo(StateActiveBackup)
		return
	}
	m.confirmFailures = 0
	m.returnedAt = m.clock.Now()
	m.enterCooldown(StateActivePrimary)
}

// primaryLost decides how long production stays on backup now that primary
// has failed. After a first outage it goes back as soon as primary answers
// again. When that return didn't last, it costs more than it brings: each one
// is two restarts of xray, which cut every open connection. So the more often
// that happens in a row, the later the next try.
func (m *Machine) primaryLost() {
	if m.justReturned() {
		m.relapses++
	} else {
		m.relapses = 0
	}
	m.startWait(m.relapseWait())
}

// justReturned reports whether production came back to primary within
// relapseWindow.
func (m *Machine) justReturned() bool {
	return !m.returnedAt.IsZero() && m.clock.Now().Sub(m.returnedAt) < relapseWindow
}

// relapseWait is how long a primary that failed `relapses` times in a row is
// left alone.
func (m *Machine) relapseWait() time.Duration {
	if m.relapses == 0 {
		return 0
	}
	return m.rollbackBackoff() << min(m.relapses-1, maxWaitDoublings)
}

func (m *Machine) startWait(d time.Duration) {
	m.backoffUntil = m.clock.Now().Add(d)
	m.backupFailures = 0
}

// waiting reports whether primary is to be left alone for now.
func (m *Machine) waiting() bool { return m.waitLeft() > 0 }

func (m *Machine) waitLeft() time.Duration {
	if m.backoffUntil.IsZero() {
		return 0
	}
	return max(0, m.backoffUntil.Sub(m.clock.Now()))
}

func (m *Machine) tickCooldown() {
	m.cooldownRemaining--
	if m.cooldownRemaining <= 0 {
		m.transitionTo(m.cooldownNext)
	}
}

func (m *Machine) enterCooldown(next State) {
	m.cooldownRemaining = m.cfg.CooldownCycles
	m.cooldownNext = next
	m.transitionTo(StateCooldown)
	if m.cooldownRemaining <= 0 {
		m.transitionTo(next) // CooldownCycles configured as 0 -- skip immediately
	}
}

func (m *Machine) transitionTo(next State) {
	if m.state == next {
		return
	}
	prev := m.state
	m.state = next
	if m.onTransition != nil {
		m.onTransition(prev, next)
	}
}

func (m *Machine) rollbackBackoff() time.Duration {
	return time.Duration(m.cfg.RollbackBackoffSeconds) * time.Second
}

// forcePrimary handles an explicit operator command (CLI/bot) to run on
// primary now, bypassing the failure-counting logic. It clears the
// failure/success counters and any pending wait so nothing defers the
// switch, and starts the count of its outages anew.
func (m *Machine) forcePrimary() {
	m.consecutiveFailures = 0
	m.isolatedSuccesses = 0
	m.confirmFailures = 0
	m.forgetOutages()
	m.backoffUntil = time.Time{}
	m.transitionTo(StateActivePrimary)
}

// forceBackup handles an explicit operator command to run on backup now.
// Unlike forcePrimary it arms the wait (RollbackBackoffSeconds from now, or
// what is left of a longer one) rather than clearing it, so the next Tick
// doesn't immediately start probing primary for automatic recovery and undo
// a deliberate operator choice. Once it is over, normal auto-recovery
// resumes.
func (m *Machine) forceBackup() {
	m.consecutiveFailures = 0
	m.isolatedSuccesses = 0
	m.confirmFailures = 0
	if !m.waiting() && !m.justReturned() {
		m.relapses = 0 // primary has long been fine: this is about something else
	}
	m.startWait(max(m.rollbackBackoff(), m.waitLeft()))
	m.transitionTo(StateActiveBackup)
}

// primaryReplaced is for a config that names another server as primary: the
// outages were the old one's, and so is a wait because of them. A wait of the
// operator's own (forceBackup) stays.
func (m *Machine) primaryReplaced() {
	if m.relapses > 0 {
		m.backoffUntil = time.Time{}
	}
	m.forgetOutages()
	m.pretestOld = true // until one comes up for the new primary, see startPretest
}

func (m *Machine) forgetOutages() {
	m.relapses = 0
	m.returnedAt = time.Time{}
}
