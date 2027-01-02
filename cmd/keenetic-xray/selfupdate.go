package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/netfetch"
	"github.com/kuzzrus/keenetic-xray-go/internal/selfupdate"
	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// postUpdateProbe builds watchPostUpdate's independent liveness check: a
// real HTTP GET through the production SOCKS inbound, same target/
// fallback/retry config the failover daemon's own health checks already
// use (see cmd/keenetic-xray/adaptiveroute.go's adaptiveRouteHealthCheck
// for the identical pattern). A single attempt per call -- watchPostUpdate
// itself is what retries, on its own postUpdatePoll cadence.
//
// The Failover fields cfg points at are read once, here, synchronously --
// not from inside the returned closure, which watchPostUpdate calls
// repeatedly on its own goroutine over the post-update window (up to
// postUpdateWindow). cfg is the same *config.Config the daemon holds, so
// re-reading it on every probe would race a concurrent bot-triggered
// mutation or Daemon.ReloadConfig (CFG-01); this closure only ever cares
// about the config as of the moment the self-update that triggered it
// completed, so a one-time snapshot is the correct behavior, not just the
// safe one.
func postUpdateProbe(cfg *config.Config) func(context.Context) error {
	opts := xrayctl.ProbeOptions{
		SOCKSAddr:    fmt.Sprintf("127.0.0.1:%d", cfg.Failover.SOCKSPort),
		URL:          cfg.Failover.HealthCheckURL,
		FallbackURLs: cfg.Failover.HealthCheckFallbackURLs,
		Retries:      cfg.Failover.CheckRetries,
		RetryDelay:   time.Duration(cfg.Failover.CheckRetryDelaySeconds) * time.Second,
		Timeout:      8 * time.Second,
	}
	return func(ctx context.Context) error {
		pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		return xrayctl.Probe(pctx, opts)
	}
}

// latestRelease is the tag of the newest release, asked of GitHub the way this
// router downloads everything else: as is, with a small TLS hello, through its
// own tunnel. Asked anew every time: an answer an hour old would have the
// update button install the release before the one it was pressed for.
func latestRelease(ctx context.Context) (string, error) {
	c := updatecheck.Checker{HTTP: netfetch.Client(40 * time.Second)}
	return c.LatestAppVersion(ctx)
}

// postUpdateWindow is how long the daemon waits for itself to reach a
// steady state after a self-update before declaring the update bad.
// postUpdatePoll is the gap between checks. Both overridden in tests.
var (
	postUpdateWindow = 2 * time.Minute
	postUpdatePoll   = 10 * time.Second
)

// steadyStateFn reports the failover machine's current state; d.State.
type steadyStateFn func(context.Context) (failover.State, bool)

// watchPostUpdate runs once at daemon startup. If a self-update marker is
// present and fresh, it waits for the daemon to be past the pause after a
// switch *and* pass an independent live probe within postUpdateWindow, and
// emits a single event either way: a confirmation (marker cleared), or a loud
// "didn't come up -- откат: keenetic-xray internal self-rollback" (marker
// kept so the command can use it). Closes out when done.
//
// On which server the probe passes makes no difference. This used to wait for
// ActivePrimary or ActiveBackup only: with primary down just then, a router
// that worked through its backup was reported as not come up.
//
// The probe matters on its own, not just as a slower way to confirm what
// state already says: State() alone was found (2026-09-20 audit) to be
// able to report a false ActivePrimary indefinitely in a single-profile
// setup (no backup configured) -- that mode runs with no health-check
// ticker at all (see internal/failover's own doc comment), so if the
// *very first* SwitchLiveTo at daemon startup silently failed (its error
// is deliberately not fatal to Run -- FAIL-02, still open), nothing ever
// re-evaluates the Machine's state again, and it just sits at its
// initial ActivePrimary value forever with no working xray process
// behind it at all. A real probe through the actual SOCKS/HTTP inbound
// can't be fooled by that.
//
// It is also what moves the way back on (selfupdate.Good): to the running
// version, once that has passed the same check -- after an update, or with no
// marker at all on a router that has no version noted yet, or another one.
func watchPostUpdate(ctx context.Context, state steadyStateFn, probe func(context.Context) error, markerPath string, out chan<- botcontrol.Event, logf func(string, ...any)) {
	defer close(out)
	running := trimV(version.Version)
	goodPath := selfupdate.GoodPath(markerPath)

	m, ok := selfupdate.ReadMarker(markerPath)
	// A leftover from something else entirely (this build somehow didn't
	// swap, or the marker is just old) -- don't nag about it, just tidy up.
	if ok && time.Since(m.StartedAt) > 15*time.Minute {
		// What it was leaving is still the way back where nothing else is
		// noted: the first update from a version that kept no such note, and
		// a daemon that took longer than this to be started again. Tidied
		// away with the marker, a version that then did not come up had
		// nothing to go back to.
		kept := false
		if _, noted := selfupdate.ReadGood(goodPath); !noted && m.IPKURL != "" && m.PrevVersion != "" && m.PrevVersion != running {
			if err := selfupdate.WriteGood(goodPath, selfupdate.Good{Version: m.PrevVersion, IPKURL: m.IPKURL, Arch: m.Arch, SHA256: m.SHA256, At: m.StartedAt}); err != nil {
				// A flash that is full, most likely. The marker is then the
				// only note of the way back that there is: it stays, for the
				// next start to try again.
				logf("post-update: путь отката на %s записать не удалось (%v) — старый маркер оставлен до следующего запуска", m.PrevVersion, err)
				kept = true
			}
		}
		if !kept {
			_ = selfupdate.ClearMarkerOf(markerPath, m)
		}
		ok = false
	}
	if !ok {
		if g, noted := selfupdate.ReadGood(goodPath); noted && g.Version == running {
			return
		}
		if _, err := packageArch(); err != nil {
			return // not a router's build: nothing to note
		}
		if _, up := waitUp(ctx, state, probe, func(string, ...any) {}); up {
			noteGood(ctx, goodPath, logf)
		}
		return
	}
	if m.From() == running {
		// The program is the file it was when the update began: the installer
		// did not get as far as opkg, or opkg let it be. The restart that
		// brought us here is somebody else's, and to call it "reinstalled" is
		// to report an update that did not happen.
		if m.Program != "" && m.Program == selfupdate.ProgramStamp(programPath()) {
			_ = selfupdate.ClearMarkerOf(markerPath, m)
			logf("post-update: программа та же, что до обновления — установщик её не заменил")
			send(ctx, out, botcontrol.Event{
				Kind: "self_update",
				Text: fmt.Sprintf("⚠️ обновление не состоялось: установщик не заменил программу, работает прежняя %s.\nПодробности: keenetic-xray logs / 📜 Логи", running),
				Time: time.Now(),
			})
			return
		}
		// A fresh marker whose version already matches what's running:
		// a same-version reinstall (`update` re-run with nothing new to
		// install). Real work happened -- opkg genuinely reinstalled and
		// restarted the daemon -- so this gets its own confirmation instead
		// of silently vanishing the way a stale leftover does; before this,
		// the operator had no way to tell "reinstalled cleanly" apart from
		// "the marker just got lost" (2026-09-20 audit, UPD-02).
		//
		// Not for a version that has not been seen working yet, though --
		// "update" pressed again after an update that did not come up: that
		// one is watched like any other, and the way back stays.
		if m.PrevVersion == running {
			_ = selfupdate.ClearMarkerOf(markerPath, m)
			logf("post-update: переустановка версии %s завершена", running)
			send(ctx, out, botcontrol.Event{
				Kind: "self_update",
				Text: fmt.Sprintf("✅ переустановка %s завершена", running),
				Time: time.Now(),
			})
			return
		}
	}

	what := fmt.Sprintf("обновление %s → %s", m.From(), running)
	if m.From() == running {
		what = "переустановка " + running
	}
	logf("post-update: слежу за тем, как поднимется %s (до %s); откат, если что, на %s", running, postUpdateWindow, m.PrevVersion)
	st, up := waitUp(ctx, state, probe, logf)
	if ctx.Err() != nil {
		return
	}
	if up {
		noteGood(ctx, goodPath, logf)
		// Noting it asks the network for the package's sum, for up to half a
		// minute, and "update" may be pressed again meanwhile. The marker
		// that is there then is that update's, and the way back it names.
		_ = selfupdate.ClearMarkerOf(markerPath, m)
		logf("post-update: демон в эфире (%s), живой пробник прошёл", st)
		text := fmt.Sprintf("✅ %s: демон в эфире", what)
		if cfg, err := config.Load(configPath()); err == nil {
			if warning := botcontrol.InactiveProfileWarning(cfg); warning != "" {
				text += "\n" + warning
			}
		}
		send(ctx, out, botcontrol.Event{
			Kind: "self_update",
			Text: text,
			Time: time.Now(),
		})
		return
	}

	logf("post-update: демон не вышел в эфир за %s после обновления до %s", postUpdateWindow, running)
	send(ctx, out, botcontrol.Event{
		Kind: "self_update",
		Text: fmt.Sprintf("⚠️ обновление до %s: демон не вышел в эфир за %s.\nОткат на %s:  keenetic-xray internal self-rollback", running, postUpdateWindow, m.PrevVersion),
		Time: time.Now(),
	})
	// Marker kept on purpose: `internal self-rollback` needs it.
}

// waitUp waits, for postUpdateWindow at most, for the daemon to be past the
// pause after a switch and to pass the live probe. st is the state it was up
// in.
func waitUp(ctx context.Context, state steadyStateFn, probe func(context.Context) error, logf func(string, ...any)) (st failover.State, up bool) {
	deadline := time.Now().Add(postUpdateWindow)
	for {
		if st, ran := state(ctx); ran && st != failover.StateCooldown {
			perr := probe(ctx)
			if perr == nil {
				return st, true
			}
			// A freshly-restarted xray may just need another moment to
			// actually start accepting connections -- same reasoning as
			// StateConfirmingRecovery not probing in the switching tick.
			// Keep polling rather than treating one failed probe as final.
			logf("post-update: состояние %s, но живой пробник пока не проходит (%v)", st, perr)
		}
		if !time.Now().Before(deadline) {
			return st, false
		}
		select {
		case <-ctx.Done():
			return st, false
		case <-time.After(postUpdatePoll):
		}
	}
}

// Variables so that a test can be a router of either architecture, and need no
// network.
var (
	packageArch      = selfupdate.RuntimeArch
	releaseChecksums = func(ctx context.Context, url string) ([]byte, error) { return netfetch.Get(ctx, url, 1<<20) }
)

// noteGood records the running version as the one to roll back to from now on
// (selfupdate.Good): it has just passed its check.
func noteGood(ctx context.Context, goodPath string, logf func(string, ...any)) {
	arch, err := packageArch()
	if err != nil {
		return // not a router's build: there is no package to go back to
	}
	gctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	g := selfupdate.Installed(version.Version, programPath(), arch)
	if err := selfupdate.NoteGood(gctx, goodPath, g, releaseChecksums); err != nil {
		logf("post-update: не записалось, что %s работает (%v) — точка отката осталась прежней", g.Version, err)
	}
}

func send(ctx context.Context, out chan<- botcontrol.Event, ev botcontrol.Event) {
	select {
	case out <- ev:
	case <-ctx.Done():
	}
}

func trimV(s string) string {
	if len(s) > 0 && s[0] == 'v' {
		return s[1:]
	}
	return s
}

// cmdSelfRollback reinstalls the .ipk recorded in the self-update marker
// -- the recovery path when an update left the daemon unable to start.
// --watchdog is for the copy that the watchdog hook goes on as.
func cmdSelfRollback(args []string) error {
	auto := len(args) == 1 && args[0] == "--watchdog"
	if len(args) != 0 && !auto {
		return fmt.Errorf("usage: keenetic-xray internal self-rollback")
	}
	return rollbackAndStart(auto)
}

// rollbackAndStart runs the rollback, by hand or from the watchdog (auto), then
// starts whatever is installed. After a rollback that worked the package's
// postinst has usually started the daemon already, and then this is a harmless
// "already running".
//
// Never next to an install or another rollback, the watchdog's against one by hand:
// opkg lets only one of them through, but the other would then start a daemon in the
// middle of it.
func rollbackAndStart(auto bool) error {
	if busy := plannedDowntime(); busy != "" {
		return fmt.Errorf("откат не начат, сейчас идёт другая работа (%s) — подожди пару минут", busy)
	}
	args, caller := []string{"internal", "self-rollback"}, "self-rollback"
	if auto {
		args, caller = append(args, "--watchdog"), "watchdog"
	}
	dir := stepOffFlash(args...)

	m, _ := selfupdate.ReadMarker(selfUpdateMarkerPath())
	_, armed := os.Stat(watchdogScriptPath())
	err := runRollback(selfUpdateMarkerPath(), dir)
	switch {
	case err != nil && auto:
		fmt.Printf("watchdog: auto-rollback failed (%v) -- starting whatever is installed now\n", err)
	case err != nil:
		fmt.Printf("откат не выполнен: %v\n", err)
	case auto:
		if nerr := writeAutoRollbackNotice(trimV(version.Version), m.PrevVersion); nerr != nil {
			fmt.Printf("watchdog: rollback succeeded but couldn't record a notice for the next boot: %v\n", nerr)
		}
	}
	busy := ""
	if err != nil {
		busy = plannedDowntime() // an install that began while the package was downloaded
	}
	if err != nil && busy == "" && armed == nil {
		// The prerm of the package that opkg removed took the watchdog down, and the
		// postinst that sets it up again may not have run. It is what tries once more.
		// One that its owner has switched off stays off.
		if _, serr := os.Stat(watchdogScriptPath()); os.IsNotExist(serr) {
			_ = exec.Command(programPath(), "watchdog", "enable").Run()
		}
	}
	if dir != "" {
		os.RemoveAll(dir)
	}
	if busy != "" {
		fmt.Printf("%s -- it starts the daemon itself\n", busy)
		return nil
	}
	return execInitStart(caller)
}

const (
	// roomyFlash is install.sh's line: with less than this free on /opt, a package
	// is downloaded into RAM.
	roomyFlash = 40 << 20
	// rollbackRAM is what the package and a copy of the program take there, twice.
	rollbackRAM = 16 << 20
	// rollbackDir begins the name of the directory of both. That copy knows by it
	// what it is.
	rollbackDir = "keenetic-xray-rollback-"
)

// Variables so that a test can have a flash of any size, and be the copy.
var (
	freeSpace = diskspace.FreeBytes
	ownPath   = os.Executable
)

// stepOffFlash lets a rollback go on as a copy of this program in RAM. A running
// program keeps the space of its file, removed by opkg or not, and on ~22 MB of
// flash the version that is to go back in has no room without it (2026-12-26: the
// router was left with a third of a program).
//
// It returns the directory of that copy, where the package goes as well. "" is for
// a router with enough flash, or without the RAM: there everything stays as it is.
func stepOffFlash(args ...string) string {
	self, err := ownPath()
	if err != nil {
		return ""
	}
	if dir := filepath.Dir(self); strings.HasPrefix(filepath.Base(dir), rollbackDir) {
		return dir // this is the copy
	}
	if free, err := freeSpace(optPath()); err != nil || free >= roomyFlash {
		return ""
	}
	if free, err := freeSpace(os.TempDir()); err != nil || free < rollbackRAM {
		return ""
	}
	dir, err := os.MkdirTemp("", rollbackDir)
	if err != nil {
		return ""
	}
	copied := filepath.Join(dir, "keenetic-xray")
	b, err := os.ReadFile(self)
	if err == nil {
		err = os.WriteFile(copied, b, 0o700)
	}
	if err != nil {
		os.RemoveAll(dir)
		return ""
	}
	err = execProgram(copied, args...) // comes back only if it failed
	fmt.Printf("откат: копия программы в %s не запускается (%v), продолжаю без неё\n", dir, err)
	return dir
}

// runRollback runs selfupdate.Rollback for both callers, the watchdog
// hook and `internal self-rollback`, with opkg's output kept in its own
// log file (rollbackLogPath). dir is what stepOffFlash returned.
//
// It also ignores the signals an init script's stop can send while opkg
// runs the package's prerm. The init script shipped since 2026-09-27
// stops only the verified daemon PID, but an rc.func-era one --
// possibly the very version being rolled back to, if a later step
// reinstalls it -- killed every process named keenetic-xray, this one
// included, mid-install (N2).
func runRollback(markerPath, dir string) error {
	signal.Ignore(syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	defer signal.Reset(syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	opts := selfupdate.RollbackOptions{
		Running: version.Version,
		OpkgLog: rollbackLogPath(),
		Program: programPath(),
		Log:     func(format string, a ...any) { fmt.Printf(format+"\n", a...) },
	}
	if dir != "" {
		opts.DownloadPath = filepath.Join(dir, "rollback.ipk")
	}
	return selfupdate.Rollback(ctx, markerPath, opts)
}

// autoRollbackMarkerWindow mirrors watchPostUpdate's own 15-minute
// staleness check: a marker older than this (or already matching the
// currently-running version) isn't evidence of a live, still-unresolved
// update -- it's a leftover from something else, and a watchdog restart
// while it happens to still exist isn't this update's fault.
const autoRollbackMarkerWindow = 15 * time.Minute

// markerIsFreshForRollback decides whether a daemon restart happening
// right now, with marker m on disk, counts as evidence this specific
// update broke startup -- factored out of cmdWatchdogRestartHook so the
// decision itself (no I/O, no rollback attempt) is unit-testable on its
// own, mirroring watchPostUpdate's identical staleness reasoning: ok
// must be true (a marker exists at all), it must be no older than
// autoRollbackMarkerWindow, and its PrevVersion must actually differ
// from currentVersion -- if they already match, either a rollback (or
// the update itself) already landed and this marker is just stale
// leftover from a stage that's already resolved.
func markerIsFreshForRollback(m selfupdate.Marker, ok bool, currentVersion string) bool {
	return ok && time.Since(m.StartedAt) <= autoRollbackMarkerWindow && m.PrevVersion != currentVersion
}

// rollbackConfirmDelay is how long decideWatchdog waits before looking
// again when a fresh update marker would otherwise make it roll back. A
// daemon legitimately restarting -- self-update's own postinst, a config
// change -- looks dead for a few seconds, and a rollback is the one
// thing here that must never fire on a false alarm (N1).
var rollbackConfirmDelay = 20 * time.Second

// decideWatchdog's view of the system -- vars so its decision is testable
// without a router.
var (
	watchdogDaemonAlive = func() bool { _, err := runningDaemonPID(); return err == nil }
	watchdogBusy        = plannedDowntime
	watchdogSleep       = time.Sleep
)

// plannedDowntime names what has stopped the daemon for a while and is going to
// start it again, "" when nothing has. The shell in which the bot replaces the
// core on a tight flash (botcontrol.coreSwapScript) counts from its first moment
// to its last: the whole script is in its command line. An xray started in the
// middle of that keeps the space that the new core is about to be written to.
func plannedDowntime() string {
	switch {
	case processNamed("opkg"):
		return "opkg is running (an install or update in progress)"
	case processMentions("ensure-xray-core"):
		return "the xray core is being replaced"
	case anyProcess("cmdline", isRollback):
		return "a rollback is under way"
	}
	return ""
}

// isRollback recognises a rollback that may still be downloading by its command
// line; a watchdog hook without one is over in no time. What runs the program for
// somebody, like `timeout 300 keenetic-xray internal self-rollback`, does not count.
func isRollback(cmdline string) bool {
	args := strings.Split(cmdline, "\x00")
	return len(args) > 2 && args[1] == "internal" && (args[2] == "self-rollback" || args[2] == "watchdog-restart-hook")
}

type watchdogAction int

const (
	watchdogLeaveAlone watchdogAction = iota
	watchdogStart
	watchdogRollback
)

// decideWatchdog decides what cmdWatchdogRestartHook does, checking for
// itself rather than trusting whoever called it.
//
// It used to trust the cron script's verdict outright -- and that
// verdict came from `S99keenetic-xray status`, which the rc.func-based
// init script didn't implement, so it said "down" on every tick (BOOT-02).
// Inside the rollback window after an update, a healthy new version was
// then rolled back (N1). Now: a daemon that is actually running (its own
// pidfile, verified) is left alone; so is anything while an install or a
// swap of the core has it stopped for a while (plannedDowntime); and a
// rollback needs the daemon found dead twice, rollbackConfirmDelay apart.
func decideWatchdog(markerFresh bool) (watchdogAction, string) {
	if watchdogDaemonAlive() {
		return watchdogLeaveAlone, "the daemon is running -- nothing to do"
	}
	if busy := watchdogBusy(); busy != "" {
		return watchdogLeaveAlone, busy + " -- not touching the daemon mid-way"
	}
	if !markerFresh {
		return watchdogStart, ""
	}
	watchdogSleep(rollbackConfirmDelay)
	if watchdogDaemonAlive() {
		return watchdogLeaveAlone, "the daemon came up while confirming -- no rollback"
	}
	if busy := watchdogBusy(); busy != "" {
		return watchdogLeaveAlone, busy + " by now -- no rollback"
	}
	return watchdogRollback, ""
}

// cmdWatchdogRestartHook is what the watchdog's cron script calls
// instead of a bare `<initScript> start` whenever it finds the daemon
// not running (see internal/install.writeWatchdogScript). If a
// self-update marker is present and fresh, the daemon being down right
// now is treated as evidence *this specific update* broke startup --
// rather than blindly restart the same broken build every 2 minutes
// forever, this rolls back to the version the marker recorded instead.
// Any other case -- no marker, a stale one, or the rollback attempt
// itself failing -- is an ordinary start, so a plain crash unrelated to
// any update is still just a plain restart, never a rollback. See
// decideWatchdog for when it does nothing at all.
//
// Runs as its own one-shot process spawned by cron, deliberately not as
// code inside the long-running daemon: if the new build is broken badly
// enough that it can never even start, there is no running daemon
// process left to notice or react -- the logic has to live somewhere
// that keeps working regardless of whether that specific binary can run
// at all, which a freshly separately-invoked `internal` subcommand is.
func cmdWatchdogRestartHook(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: keenetic-xray internal watchdog-restart-hook")
	}
	markerPath := selfUpdateMarkerPath()
	m, ok := selfupdate.ReadMarker(markerPath)

	action, why := decideWatchdog(markerIsFreshForRollback(m, ok, trimV(version.Version)))
	switch action {
	case watchdogLeaveAlone:
		fmt.Println("watchdog:", why)
		return nil
	case watchdogRollback:
		fmt.Printf("watchdog: daemon down with an unresolved update marker (%s -> %s, started %s ago) -- rolling back instead of restarting\n",
			m.PrevVersion, trimV(version.Version), time.Since(m.StartedAt).Round(time.Second))
		return rollbackAndStart(true)
	}
	return execInitStart("watchdog")
}

// processNamed reports whether any running process's /proc/<pid>/comm
// is name. False wherever /proc isn't there (off Linux).
func processNamed(name string) bool {
	return anyProcess("comm", func(comm string) bool { return strings.TrimSpace(comm) == name })
}

// processMentions reports whether text is in the command line of any running
// process, be it in the middle of a script that a shell was given with -c.
func processMentions(text string) bool {
	return anyProcess("cmdline", func(cmdline string) bool { return strings.Contains(cmdline, text) })
}

// anyProcess reports whether match holds for this file of any /proc/<pid> but our
// own.
func anyProcess(file string, match func(string) bool) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err != nil || pid == os.Getpid() {
			continue
		}
		if b, err := os.ReadFile("/proc/" + e.Name() + "/" + file); err == nil && match(string(b)) {
			return true
		}
	}
	return false
}

// autoRollbackNotice is what cmdWatchdogRestartHook leaves behind after a
// successful auto-rollback -- Rollback itself already clears the
// self-update marker on success, so by the time the rolled-back build's
// own watchAutoRollbackNotice goroutine runs (next boot), the marker is
// long gone and can't be what carries this news forward.
type autoRollbackNotice struct {
	BadVersion   string    `json:"bad_version"`    // the update that broke startup and got rolled back
	RolledBackTo string    `json:"rolled_back_to"` // the version now running again
	At           time.Time `json:"at"`
}

func writeAutoRollbackNotice(badVersion, rolledBackTo string) error {
	b, err := json.Marshal(autoRollbackNotice{BadVersion: badVersion, RolledBackTo: rolledBackTo, At: time.Now()})
	if err != nil {
		return err
	}
	return os.WriteFile(autoRollbackNoticePath(), b, 0o644)
}

// watchAutoRollbackNotice runs once at daemon startup, the same shape as
// watchPostUpdate: if the watchdog had to auto-rollback a bad update
// before this process ever got a chance to run, tell the operator now
// instead of leaving it to be found by chance in the log. A missing or
// unreadable notice file is the common case (no rollback happened) and
// not an error -- just nothing to report.
func watchAutoRollbackNotice(ctx context.Context, out chan<- botcontrol.Event) {
	defer close(out)
	path := autoRollbackNoticePath()
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	_ = os.Remove(path)
	var n autoRollbackNotice
	if json.Unmarshal(b, &n) != nil {
		return
	}
	send(ctx, out, botcontrol.Event{
		Kind: "self_update",
		Text: fmt.Sprintf("♻️ автоматический откат: обновление до %s не смогло запуститься, watchdog откатил обратно на %s", n.BadVersion, n.RolledBackTo),
		Time: time.Now(),
	})
}
