package failover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// Paths are the filesystem locations the daemon reads/writes.
type Paths struct {
	XrayBinary       string
	NaiveBinary      string // vendored `naive` binary; only needed when a naive profile is in play (see ensureNaiveSidecar)
	ProductionConfig string
	PretestConfig    string
	SweepConfig      string    // the quality sweep's scratch config (internal/health); only to find an xray left running on it
	Env              []string  // extra env vars for the supervised xray-core processes; nil inherits the parent's environment (test hook, see xrayctl.Supervisor.Env)
	XrayStderr       io.Writer // where supervised xray-core stderr goes; nil discards it
}

// realActions implements Actions against real xray-core processes (via
// xrayctl.Supervisor) and real config files (via internal/config). It is
// the only piece of this package that touches a process or the network;
// Machine itself never does.
type realActions struct {
	paths Paths
	cfg   *config.Config
	socks string // "127.0.0.1:<SOCKSPort>", precomputed once

	prod    *xrayctl.Supervisor
	pretest *xrayctl.Supervisor

	// prodNaive / pretestNaive are the `naive` sidecar processes backing
	// prod/pretest when the live profile at that role is Protocol=="naive"
	// -- nil whenever that role is on a plain vless profile. See
	// ensureNaiveSidecar.
	prodNaive    *xrayctl.Supervisor
	pretestNaive *xrayctl.Supervisor

	liveRole Role // the role production was last successfully switched to
	started  bool // ... and it has been, at least once: liveRole is not just its zero value

	// proxyInUse, when set, reports whether Keenetic's Proxy interface
	// points at the production inbound -- see lanInbound. nil (tests,
	// anything off a router) means it never does.
	proxyInUse func(ctx context.Context, cfg *config.Config) (bool, error)
	// inboundOnLAN is whether the production config last written binds
	// all interfaces rather than loopback. Written by SwitchLiveTo on the
	// Run goroutine, read by the reconcile loop (Daemon.InboundOnLAN),
	// hence atomic.
	inboundOnLAN atomic.Bool

	// The TUN inbound's bookkeeping, see tun.go. tunLive: the production
	// config last written carries it. tunWrittenAt (unix nanos): when that
	// was, and tunCrashes: production crashes since -- the breaker's input.
	// tunTrippedAt (unix nanos, 0 = never): when the breaker took the
	// inbound out again. Written on the Run goroutine (SwitchLiveTo) and the
	// production Supervisor's (noteXrayCrash), read by the reconcile loop,
	// hence atomic.
	tunLive      atomic.Bool
	tunWrittenAt atomic.Int64
	tunCrashes   atomic.Int32
	tunTrippedAt atomic.Int64

	// probes is the recent health-check history, appended by ProbeLive /
	// ProbeBoth. Only ever touched on the Run goroutine (Tick calls
	// the probes; Snapshot copies this) so it needs no lock, same as
	// Daemon.transitions.
	probes []ProbeResult

	// backupOverride, when non-nil, is what SwitchLiveTo(RoleBackup) binds
	// to instead of cfg.Backup() -- an ephemeral substitute picked by
	// RotateBackupCandidate when the *configured* backup itself goes
	// unhealthy while live and a subscription's pool has an untried
	// alternative. Never persisted to config: cleared back to nil the
	// moment SwitchLiveTo(RolePrimary) succeeds (the "both configured
	// slots are down" episode is over) or an operator/config action
	// takes explicit control (Daemon.ForceSwitch, Daemon.ReloadConfig) --
	// so a transient substitution can never silently outlive the failure
	// that caused it, or fight a deliberate choice the operator just made.
	backupOverride *config.Profile
	// backupTried remembers which profiles (by ImportKey) have already
	// been tried as the ephemeral backup this episode, so
	// RotateBackupCandidate doesn't immediately retry one that just
	// failed, and can report the pool exhausted once every candidate has
	// had a turn. backupExhausted: that has been reported, and once is
	// enough until backup has answered again. Both reset alongside
	// backupOverride, see endBackupEpisode.
	backupTried     map[string]bool
	backupExhausted bool
	// OnBackupRotate, if set, is called by RotateBackupCandidate whenever
	// it changes the backup candidate (from, to both non-nil) or gives up
	// because the pool is exhausted (to == nil). Wired by Daemon to emit
	// a chat-facing event -- realActions itself stays free of UX
	// concerns, same as everywhere else in this file.
	OnBackupRotate func(from, to *config.Profile)
}

// currentBackup is whichever profile RoleBackup resolves to right now:
// the ephemeral pool override if one is active, otherwise the configured
// backup.
func (a *realActions) currentBackup() *config.Profile {
	if a.backupOverride != nil {
		return a.backupOverride
	}
	return a.cfg.Backup()
}

// RotateBackupCandidate implements Actions.RotateBackupCandidate --
// called when the live connection currently playing backup has failed
// its own health checks. Picks the first profile in cfg.Profiles (a
// subscription's full pool, or just primary+backup for a two-link setup)
// that isn't primary and hasn't been tried as backup yet this episode.
func (a *realActions) RotateBackupCandidate() bool {
	if a.backupTried == nil {
		a.backupTried = map[string]bool{}
	}
	current := a.currentBackup()
	if current != nil {
		a.backupTried[current.ImportKey()] = true
	}
	primary := primaryKey(a.cfg)
	for i := range a.cfg.Profiles {
		p := &a.cfg.Profiles[i]
		key := p.ImportKey()
		if key == primary || a.backupTried[key] || p.Validate() != nil {
			continue
		}
		a.backupOverride = p
		if a.OnBackupRotate != nil {
			a.OnBackupRotate(current, p)
		}
		return true
	}
	if a.OnBackupRotate != nil && !a.backupExhausted {
		a.OnBackupRotate(current, nil)
	}
	a.backupExhausted = true
	return false
}

// endBackupEpisode makes the configured backup the one to use again.
func (a *realActions) endBackupEpisode() {
	a.backupOverride = nil
	a.backupTried = nil
	a.backupExhausted = false
}

func newRealActions(paths Paths, cfg *config.Config) *realActions {
	return &realActions{
		paths: paths,
		cfg:   cfg,
		socks: fmt.Sprintf("127.0.0.1:%d", cfg.Failover.SOCKSPort),
		prod: &xrayctl.Supervisor{
			BinaryPath: paths.XrayBinary,
			ConfigPath: paths.ProductionConfig,
			Name:       "production",
			Env:        paths.Env,
			Stderr:     paths.XrayStderr,
		},
	}
}

// ProbeLive and ProbeBoth cap the *whole* Probe call -- every URL and
// retry -- at probeTimeout(), the same duration as Run's tick interval.
// ProbeOptions.Timeout below is only a per-attempt ceiling: with several
// fallback URLs and retries all getting their own fresh per-attempt
// timeout, a single Probe call could otherwise run for URLs*(retries+1)
// attempts worth of time -- multiple minutes, in the worst case, versus
// the one probeTimeout() a Tick is meant to take. Run's select loop
// processes one thing at a time, so a Tick running that long delays
// every other daemon interaction (ForceSwitch, Snapshot -- the latter is
// what the bot-control agent's heartbeat reads) for just as long. A slow
// first URL cannot eat the whole budget: Probe asks the next one meanwhile.
func (a *realActions) ProbeLive(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, a.probeTimeout())
	defer cancel()
	start := time.Now()
	err := xrayctl.Probe(ctx, a.probeOptions(a.socks))
	a.recordProbe(probeResult(true, start, err))
	xrayctl.NoteLiveProbe(err)
	return err
}

// ProbeBoth asks the two at the same time: with both servers down, one after
// the other would make for a Tick of twice the length.
func (a *realActions) ProbeBoth(ctx context.Context) (live, isolated error) {
	ctx, cancel := context.WithTimeout(ctx, a.probeTimeout())
	defer cancel()
	start := time.Now()
	pretest := a.probeOptions(fmt.Sprintf("127.0.0.1:%d", a.cfg.Failover.PretestPort))
	var isolatedResult ProbeResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		isolated = xrayctl.Probe(ctx, pretest)
		isolatedResult = probeResult(false, start, isolated)
	}()
	live = xrayctl.Probe(ctx, a.probeOptions(a.socks))
	liveResult := probeResult(true, start, live)
	xrayctl.NoteLiveProbe(live)
	<-done
	// The live one last, for lastProbeReason: what it says decides more often.
	a.recordProbe(isolatedResult)
	a.recordProbe(liveResult)
	return live, isolated
}

// probeResult is for right after the probe: the time it took ends here.
func probeResult(live bool, start time.Time, err error) ProbeResult {
	return ProbeResult{
		At:      start,
		Live:    live,
		OK:      err == nil,
		Latency: time.Since(start),
		Reason:  classifyProbeErr(err),
	}
}

func (a *realActions) recordProbe(r ProbeResult) {
	if r.Live && r.OK {
		a.backupExhausted = false
	}
	a.probes = append(a.probes, r)
	if len(a.probes) > maxProbes {
		a.probes = a.probes[len(a.probes)-maxProbes:]
	}
}

// lastProbeReason returns the Reason of the most recent probe if it
// failed, "" otherwise. recordTransition calls this right after a probe
// failure is what triggered the transition (ProbeLive/ProbeBoth append
// to probes synchronously, in the same Tick, before the state machine
// acts on the error) -- so the last entry is always the one responsible.
func (a *realActions) lastProbeReason() string {
	if n := len(a.probes); n > 0 && !a.probes[n-1].OK {
		return a.probes[n-1].Reason
	}
	return ""
}

// classifyProbeErr reduces a probe error to a short Russian class for the
// doctor summary. It matches on the error text because xrayctl.Probe
// wraps net/http and SOCKS errors as strings rather than typed values.
func classifyProbeErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "таймаут"
	}
	s := err.Error()
	switch {
	// SOCKS first: "connecting to SOCKS5 proxy ...: connection refused"
	// means xray's own local inbound is down, a distinct (and more
	// actionable) fault from the upstream refusing.
	case strings.Contains(s, "SOCKS5"), strings.Contains(s, "SOCKS proxy"):
		return "SOCKS"
	case strings.Contains(s, "context deadline exceeded"), strings.Contains(s, "Client.Timeout"), strings.Contains(s, "i/o timeout"):
		return "таймаут"
	case strings.Contains(s, "connection refused"):
		return "отказ соединения"
	case strings.Contains(s, "no such host"), strings.Contains(s, "server misbehaving"):
		return "DNS"
	case strings.Contains(s, "connection reset"):
		return "сброс соединения"
	}
	if i := strings.Index(s, "returned status "); i >= 0 {
		rest := s[i+len("returned status "):]
		if code, _, _ := strings.Cut(rest, " "); code != "" {
			return "HTTP " + code
		}
		return "HTTP"
	}
	return "ошибка"
}

// probeOptions builds the shared probe configuration (URL + fallbacks +
// retries, from cfg.Failover) for a given SOCKS address -- the live and
// isolated-pretest probes differ only in which local inbound they hit.
func (a *realActions) probeOptions(socksAddr string) xrayctl.ProbeOptions {
	return xrayctl.ProbeOptions{
		SOCKSAddr:    socksAddr,
		URL:          a.cfg.Failover.HealthCheckURL,
		FallbackURLs: a.cfg.Failover.HealthCheckFallbackURLs,
		Retries:      a.cfg.Failover.CheckRetries,
		RetryDelay:   time.Duration(a.cfg.Failover.CheckRetryDelaySeconds) * time.Second,
		Timeout:      a.probeTimeout(),
	}
}

func (a *realActions) probeTimeout() time.Duration {
	interval := time.Duration(a.cfg.Failover.CheckIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = time.Duration(config.DefaultFailoverConfig().CheckIntervalSeconds) * time.Second
	}
	return interval
}

// naiveProdPort / naivePretestPort are the fixed local ports the
// production and pretest `naive` sidecars listen on -- offset from
// PretestPort so they never collide with SOCKSPort/HTTPPort/PretestPort
// (there's no validation guarding against a manually-configured overlap,
// consistent with how those existing ports aren't cross-checked either).
func (a *realActions) naiveProdPort() int    { return naiveProdPort(a.cfg) }
func (a *realActions) naivePretestPort() int { return naivePretestPort(a.cfg) }

func naiveProdPort(cfg *config.Config) int    { return cfg.Failover.PretestPort + 2 }
func naivePretestPort(cfg *config.Config) int { return cfg.Failover.PretestPort + 3 }

// naiveListen is where the sidecar of one role listens.
func naiveListen(port int) string {
	return "socks://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// naiveListenArg was the first argument of a sidecar while its settings were
// its arguments, and is what one left behind by such a daemon is known by (see
// leftovers).
func naiveListenArg(port int) string {
	return "--listen=" + naiveListen(port)
}

// The names of the two sidecars: of their supervisors, and of their settings.
const (
	naiveProdName    = "naive-production"
	naivePretestName = "naive-pretest"
)

// naiveSettingsPath is where the settings of a sidecar are: next to the xray
// configs, which hold secrets of the same kind and are kept the same way. Of
// the two it is the pretest one they go by, so that a production config that
// cannot be written does not take the sidecar down with it.
func naiveSettingsPath(paths Paths, name string) string {
	return filepath.Join(filepath.Dir(paths.PretestConfig), name+".json")
}

// writeNaiveSettings writes what the sidecar is started on. The address of the
// server carries the user's password, and as an argument -- which is how it
// was passed -- any local process could read it from /proc/<pid>/cmdline, and
// so could every `ps` that ends up in a diagnostic bundle. naive takes the
// same options from a JSON file (USAGE.txt: `naive [/path/to/config.json]`),
// and this one is the owner's alone.
func writeNaiveSettings(path string, port int, p *config.Profile) error {
	proxyURL := (&url.URL{
		Scheme: "https",
		User:   url.UserPassword(p.User, p.Password),
		Host:   net.JoinHostPort(p.Address, strconv.Itoa(p.Port)),
	}).String()
	data, err := json.Marshal(map[string]string{
		"listen": naiveListen(port),
		"proxy":  proxyURL,
		"log":    "", // to stderr, what `--log` without a path was
	})
	if err != nil {
		return err
	}
	// A new file that takes the place of the old one, and is the owner's from
	// the moment it is made. Written into the one that was there, the password
	// was in a file of that one's mode until the chmod after it: os.WriteFile
	// keeps the mode of a file it finds.
	return atomicfile.Write(path, data, 0o600)
}

// ensureNaiveSidecar reconciles a naive sidecar Supervisor against the
// profile that's about to go live at a role: nil when p isn't a naive
// profile (any existing sidecar is stopped), otherwise a freshly
// (re)started Supervisor bound to port. existing, if non-nil, is always
// stopped first -- like a.prod.Restart() for the xray process itself, a
// role/profile change here is a deliberate interruption, not a seamless
// handover: port is fixed per role, so an old and a new sidecar can never
// both be bound to it at once, and every other apply in this file (prod,
// pretest) already works the same stop-then-start way.
func (a *realActions) ensureNaiveSidecar(existing *xrayctl.Supervisor, p *config.Profile, port int, name string) (*xrayctl.Supervisor, error) {
	if existing != nil {
		existing.Stop()
	}
	settings := naiveSettingsPath(a.paths, name)
	if p == nil || p.Protocol != "naive" {
		// The password of a profile that is not in use any more.
		if err := os.Remove(settings); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("removing the settings of the naive sidecar: %w", err)
		}
		return nil, nil
	}
	if a.paths.NaiveBinary == "" {
		return nil, fmt.Errorf("naive sidecar binary not configured")
	}
	if _, err := os.Stat(a.paths.NaiveBinary); err != nil {
		return nil, fmt.Errorf("naive binary not found at %s -- run `keenetic-xray internal ensure-naive-core`: %w", a.paths.NaiveBinary, err)
	}

	if err := writeNaiveSettings(settings, port, p); err != nil {
		return nil, fmt.Errorf("writing the settings of the naive sidecar: %w", err)
	}
	sup := &xrayctl.Supervisor{
		BinaryPath: a.paths.NaiveBinary,
		Args:       []string{settings},
		Name:       name,
		Env:        a.paths.Env,
		Stderr:     a.paths.XrayStderr,
	}
	if err := sup.Start(); err != nil {
		return nil, fmt.Errorf("starting naive sidecar: %w", err)
	}
	return sup, nil
}

// stopProdNaive tears down the production naive sidecar, if any.
func (a *realActions) stopProdNaive() {
	if a.prodNaive != nil {
		a.prodNaive.Stop()
		a.prodNaive = nil
	}
	a.forgetNaive(naiveProdName)
}

// forgetNaive removes the settings of a sidecar that is not running: they are
// a password on disk for as long as they are there, and the next start writes
// them anew.
func (a *realActions) forgetNaive(name string) {
	_ = os.Remove(naiveSettingsPath(a.paths, name))
}

func (a *realActions) SwitchLiveTo(ctx context.Context, role Role) error {
	profile := a.cfg.Primary()
	if role == RoleBackup {
		profile = a.currentBackup()
	} else {
		// Back on primary -- whatever "both configured slots are down"
		// episode RotateBackupCandidate might have been mid-way through
		// is over; the next time backup is needed it should start fresh
		// from the actually-configured one, not a stale substitute.
		a.endBackupEpisode()
	}
	if profile == nil {
		return fmt.Errorf("no %s profile configured", role)
	}
	xrayctl.ForgetLiveProbe() // it was about the server we are leaving

	naive, err := a.ensureNaiveSidecar(a.prodNaive, profile, a.naiveProdPort(), naiveProdName)
	if err != nil {
		return fmt.Errorf("naive sidecar: %w", err)
	}
	a.prodNaive = naive
	sidecarPort := 0
	if naive != nil {
		sidecarPort = a.naiveProdPort()
	}

	// The pretest instance stays loopback-only.
	lan := a.lanInbound(ctx)
	listen := ""
	if lan {
		listen = "0.0.0.0"
	}
	tun := a.tunInboundOpts()
	data, err := productionConfig(a.cfg, *profile, listen, tun, sidecarPort)
	if err != nil {
		return fmt.Errorf("generating production config: %w", err)
	}
	if err := os.WriteFile(a.paths.ProductionConfig, data, 0o600); err != nil {
		return fmt.Errorf("writing production config: %w", err)
	}
	a.inboundOnLAN.Store(lan)
	a.noteTunWritten(tun != nil)

	if err := a.prod.Restart(); err != nil {
		return err
	}
	a.liveRole, a.started = role, true
	return nil
}

// lanInbound reports whether the production inbound has to be reachable
// from Keenetic over the LAN -- bound to all interfaces, not loopback.
// It does whenever Proxy0 or the WG transport carries traffic into it.
// proxy0.enabled and wg_transport.enabled say so directly, but Proxy0
// can point at the inbound with proxy0.enabled off -- the flag only says
// whether the daemon manages the upstream (see cmd/keenetic-xray's
// proxy0InUse) -- so the router is asked about that too. Deciding by the
// flags alone left a router set up that way (confirmed live, 2026-09-27)
// working only for as long as the WG transport stayed on: turning it off
// rebound xray to loopback, and Proxy0 got "connection refused". When
// the router can't answer, the last decision stands.
func (a *realActions) lanInbound(ctx context.Context) bool {
	if a.cfg.Proxy0.Enabled || a.cfg.WGTransport.Enabled {
		return true
	}
	if a.proxyInUse == nil {
		return false
	}
	inUse, err := a.proxyInUse(ctx, a.cfg)
	if err != nil {
		prev, where := a.inboundOnLAN.Load(), "loopback"
		if prev {
			where = "all interfaces"
		}
		fmt.Printf("failover: can't tell whether %s points at the inbound (%v) -- keeping it on %s\n", a.cfg.Proxy0.IfaceName(), err, where)
		return prev
	}
	return inUse
}

func (a *realActions) StartIsolatedPretest(ctx context.Context) error {
	primary := a.cfg.Primary()
	if primary == nil {
		return fmt.Errorf("no primary profile configured")
	}

	naive, err := a.ensureNaiveSidecar(a.pretestNaive, primary, a.naivePretestPort(), naivePretestName)
	if err != nil {
		return fmt.Errorf("naive sidecar: %w", err)
	}
	a.pretestNaive = naive
	sidecarPort := 0
	if naive != nil {
		sidecarPort = a.naivePretestPort()
	}

	data, err := config.GenerateXrayConfig(config.XrayConfigOptions{
		SOCKSPort:    a.cfg.Failover.PretestPort,
		Outbound:     *primary,
		XHTTPMode:    a.cfg.XHTTPMode,
		SidecarSOCKS: sidecarPort,
		SmallRAM:     smallRAM(),
	})
	if err != nil {
		return fmt.Errorf("generating pretest config: %w", err)
	}
	if err := os.WriteFile(a.paths.PretestConfig, data, 0o600); err != nil {
		return fmt.Errorf("writing pretest config: %w", err)
	}

	if a.pretest != nil {
		a.pretest.Stop()
	}
	a.pretest = &xrayctl.Supervisor{
		BinaryPath: a.paths.XrayBinary,
		ConfigPath: a.paths.PretestConfig,
		Name:       "pretest",
		Env:        a.paths.Env,
		Stderr:     a.paths.XrayStderr,
	}
	return a.pretest.Start()
}

func (a *realActions) StopIsolatedPretest(ctx context.Context) error {
	if a.pretest != nil {
		a.pretest.Stop()
		a.pretest = nil
	}
	if a.pretestNaive != nil {
		a.pretestNaive.Stop()
		a.pretestNaive = nil
	}
	a.forgetNaive(naivePretestName)
	return nil
}

// stopAll ends every process that is supervised here.
func (a *realActions) stopAll() {
	_ = a.StopIsolatedPretest(context.Background())
	a.stopProdNaive()
	a.prod.Stop()
}

// wgInboundOpts builds the xray `wireguard` inbound options from the WG
// transport config, or nil when it's off or its key material isn't in
// place yet. The pretest instance never gets a WG inbound.
func wgInboundOpts(cfg *config.Config) *config.WGInboundOptions {
	w := cfg.WGTransport
	if !w.Enabled || !w.Ready() {
		return nil
	}
	return &config.WGInboundOptions{
		ListenHost:     "0.0.0.0",
		Port:           w.WGPort(),
		SecretKey:      w.XraySecretKey,
		MTU:            w.WGMTU(),
		PeerPublicKey:  w.KeeneticPublicKey,
		PeerPSK:        w.PSK,
		PeerAllowedIPs: []string{"0.0.0.0/0"},
	}
}

// transparentInboundOpts returns the dokodemo-door inbound opts when
// Susanin Phase 2 adaptive routing (cfg.AdaptiveRoute) is on, nil
// otherwise. Never set for the isolated pretest instance, same as WG.
func transparentInboundOpts(cfg *config.Config) *config.TransparentOptions {
	if !cfg.AdaptiveRoute.Enabled {
		return nil
	}
	return &config.TransparentOptions{Port: cfg.AdaptiveRoute.EffectivePort()}
}

// Daemon drives a Machine on a real ticker, using real xray-core processes
// and config files. Subscription refresh is deliberately not wired in
// here -- it's CLI/bot-triggered, not something the core failover loop
// needs to own.
//
// Machine itself is not safe for concurrent use -- it's designed to be
// driven by a single goroutine (Run's own loop). External callers (the
// bot-control agent, running in its own goroutine) never touch it
// directly: ForceSwitch/State submit a closure on the commands channel
// and Run's select loop executes it in between ticks, so a command can
// never race with an in-flight Tick.
type Daemon struct {
	machine  *Machine
	actions  *realActions
	cfg      *config.Config
	commands chan daemonCommand

	// ticker is the health-check ticker, there for as long as the config
	// names a backup to fail over to (setMode) -- nil in single-profile
	// mode and before Run has a primary. FAIL-01: ReloadConfig resets it
	// when CheckIntervalSeconds changed; without this, a live-reloaded
	// interval updated d.machine.cfg but the ticker itself kept firing on
	// the old schedule until a process restart. Set only in Run, Reset
	// only from a do()-routed closure -- both always on Run's own
	// goroutine, same as transitions below, so this needs no lock.
	ticker *time.Ticker

	startedAt     time.Time
	transitions   []Transition // bounded history, oldest first; appended on the Run goroutine only
	leftPrimaryAt time.Time    // when primary was last left, zero while the machine is on it; same goroutine
	events        chan Event   // buffered; non-blocking sends, dropped if full

	// crash-loop detection; touched only on the production Supervisor's
	// goroutine (via noteXrayCrash), so no lock.
	crashes         []time.Time
	crashLoopWarned bool
}

// Transition is one recorded failover state change, for `status` output
// and push notifications.
type Transition struct {
	At   time.Time
	From State
	To   State
	Wait time.Duration // how long primary is left alone from here on; 0 = it is tested right away
}

// EventKind tags a Daemon Event.
type EventKind int

const (
	// EventDaemonStart: Run has started and production is up -- on primary,
	// unless an operator's switch to backup was what brought it up.
	EventDaemonStart EventKind = iota
	// EventFailover: the state machine changed phase (From -> To). Detail
	// carries the classified reason of the probe failure that triggered
	// it ("таймаут", "отказ соединения", ...), "" if the transition wasn't
	// failure-triggered (e.g. a successful recovery).
	EventFailover
	// EventXrayCrashLoop: the production xray-core process has crashed and
	// been restarted too many times in a short window. Detail carries the
	// count/window.
	EventXrayCrashLoop
	// EventBackupRotated: the ephemeral pool fallback (see realActions'
	// own doc comment) changed which profile plays backup because the
	// previous one failed its own live health check, or gave up because
	// every pool candidate has already been tried this episode (reported
	// once). Detail carries a ready Russian description either way, same as
	// EventXrayCrashLoop.
	EventBackupRotated
	// EventTunSuspended: production xray crashed right after the TUN
	// inbound was added to its config, so the inbound was taken out again
	// (see tun.go) and the proxy runs without the TUN transport. Detail
	// carries a ready Russian description.
	EventTunSuspended
	// EventTunGateClosed / EventTunGateOpened: the TUN gate (internal/tungate)
	// closed the OpkgTun interface because the tunnel stopped answering, or
	// opened it again. Detail is the reason in Russian. Sent through Notify.
	EventTunGateClosed
	EventTunGateOpened
)

// Event is a noteworthy daemon occurrence, for out-of-band notification
// (the bot DMs the operator). Rendering to human text is the consumer's
// job -- this package stays free of UX strings.
type Event struct {
	At     time.Time
	Kind   EventKind
	From   State         // EventFailover
	To     State         // EventFailover
	Wait   time.Duration // EventFailover: see Transition
	Detail string        // EventXrayCrashLoop: e.g. "5 раз за 5 мин"; EventFailover: probe failure reason, see above
}

// crashLoopCount / crashLoopWindow: this many production-xray crashes
// within this window trips one EventXrayCrashLoop advisory.
const (
	crashLoopCount  = 5
	crashLoopWindow = 5 * time.Minute
)

// maxTransitions bounds the in-memory history: it feeds `status` output
// and push notifications, it is not an audit log. An outage makes for six or
// seven, and `status` counts those of the last hour.
const maxTransitions = 60

// maxProbes bounds the recent health-check history kept for `doctor`, so
// an operator can see *why* primary was judged down (timeout vs refused
// vs HTTP 5xx) after the fact. Purely in-memory, wiped on restart, like
// the transition history.
const maxProbes = 30

// ProbeResult is one recorded health check, newest last.
type ProbeResult struct {
	At      time.Time
	Live    bool          // true = against the live production proxy; false = the isolated recovery pretest
	OK      bool          // the probe succeeded
	Latency time.Duration // how long the probe call took
	Reason  string        // "" when OK; a short class otherwise ("таймаут", "отказ соединения", "DNS", "HTTP 503", ...)
}

// eventBuffer is how many unconsumed events are held before new ones are
// dropped -- if nothing is draining Events() there is nobody to notify.
const eventBuffer = 16

type daemonCommand struct {
	fn func(context.Context)
}

// NewDaemon builds a Daemon wired to real components.
func NewDaemon(paths Paths, cfg *config.Config) *Daemon {
	actions := newRealActions(paths, cfg)
	machine := NewMachine(failoverConfig(cfg.Failover), actions, nil, StateActivePrimary)
	d := &Daemon{
		machine:   machine,
		actions:   actions,
		cfg:       cfg,
		commands:  make(chan daemonCommand),
		startedAt: time.Now(),
		events:    make(chan Event, eventBuffer),
	}
	// transitionTo runs only on the Run goroutine (via Tick) or on a
	// command closure (via ForceSwitch), both serialized by Run's select
	// loop -- the same goroutine Snapshot reads on, so the slice needs no
	// lock.
	machine.onTransition = d.recordTransition
	actions.prod.OnRestart = d.noteXrayCrash
	actions.OnBackupRotate = d.noteBackupRotate
	return d
}

// noteXrayCrash is called from the production Supervisor's goroutine on
// every crash-triggered restart. It keeps a short ring of crash times
// and emits one EventXrayCrashLoop when crashLoopCount land within
// crashLoopWindow, re-arming once xray has been stable for a full window.
// The ring is only ever touched here (one Supervisor -> one goroutine),
// so it needs no lock; emit is a non-blocking channel send, safe from
// any goroutine.
func (d *Daemon) noteXrayCrash() {
	d.noteTunCrash()
	now := time.Now()
	if n := len(d.crashes); n > 0 && now.Sub(d.crashes[n-1]) > crashLoopWindow {
		d.crashes = d.crashes[:0] // stable for a full window -> recovered
		d.crashLoopWarned = false
	}
	d.crashes = append(d.crashes, now)
	if len(d.crashes) > crashLoopCount {
		d.crashes = d.crashes[len(d.crashes)-crashLoopCount:]
	}
	if d.crashLoopWarned || len(d.crashes) < crashLoopCount {
		return
	}
	if now.Sub(d.crashes[0]) <= crashLoopWindow {
		d.crashLoopWarned = true
		d.emit(Event{
			At: now, Kind: EventXrayCrashLoop,
			Detail: fmt.Sprintf("%d раз за %s", len(d.crashes), shortWindow(crashLoopWindow)),
		})
	}
}

// noteBackupRotate emits a chat-facing event whenever the ephemeral pool
// fallback (see realActions.RotateBackupCandidate) changes which profile
// plays backup, or runs out of untried candidates. Called directly from
// RotateBackupCandidate, itself only ever called from Tick -- so, like
// recordTransition, this runs on the Run goroutine and needs no lock.
func (d *Daemon) noteBackupRotate(from, to *config.Profile) {
	fromName := "backup"
	if from != nil {
		fromName = from.Remark
	}
	if to == nil {
		d.emit(Event{At: time.Now(), Kind: EventBackupRotated,
			Detail: fmt.Sprintf("%s недоступен, других серверов на замену нет — вернусь на primary, как только он ответит", fromName)})
		return
	}
	d.emit(Event{At: time.Now(), Kind: EventBackupRotated,
		Detail: fmt.Sprintf("%s недоступен, пробую %s из пула подписки", fromName, to.Remark)})
}

func shortWindow(d time.Duration) string {
	if m := int(d.Minutes()); m >= 1 {
		return fmt.Sprintf("%d мин", m)
	}
	return fmt.Sprintf("%d с", int(d.Seconds()))
}

func (d *Daemon) recordTransition(from, to State) {
	now, wait, reason := time.Now(), d.machine.waitLeft(), d.actions.lastProbeReason()
	if from == StateActivePrimary {
		d.leftPrimaryAt = now
	} else if to == StateActivePrimary {
		d.leftPrimaryAt = time.Time{}
	}
	d.transitions = append(d.transitions, Transition{At: now, From: from, To: to, Wait: wait})
	if len(d.transitions) > maxTransitions {
		d.transitions = d.transitions[len(d.transitions)-maxTransitions:]
	}
	d.emit(Event{At: now, Kind: EventFailover, From: from, To: to, Wait: wait, Detail: reason})

	line := fmt.Sprintf("%s failover: %s -> %s", now.Format("15:04:05"), from, to)
	if from != StateCooldown { // the way into it has said the rest
		if reason != "" {
			line += " (" + reason + ")"
		}
		if wait > 0 {
			line += fmt.Sprintf(", primary is left alone for %s", wait.Round(time.Second))
		}
		if n := d.machine.relapses; wait > 0 && n > 0 {
			line += fmt.Sprintf(" (failed again soon after a return, %d in a row)", n)
		}
	}
	fmt.Println(line)
}

// emit does a non-blocking send on the events channel -- a full buffer
// (nobody draining) drops the event rather than stalling the Run loop.
func (d *Daemon) emit(ev Event) {
	select {
	case d.events <- ev:
	default:
	}
}

// Notify puts an event from outside this package (the TUN gate) on the same
// stream as the daemon's own. Non-blocking, like every other emit.
func (d *Daemon) Notify(ev Event) {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	d.emit(ev)
}

// Events is a stream of noteworthy daemon occurrences for out-of-band
// notification. Buffered and lossy: an event is dropped if the consumer
// falls too far behind. Never closed; it stops producing when Run stops.
func (d *Daemon) Events() <-chan Event { return d.events }

// Snapshot is a consistent read of the daemon's observable state.
type Snapshot struct {
	State       State
	LiveRole    Role      // which profile production is pointed at (last successful SwitchLiveTo)
	StartedAt   time.Time // time.Since(StartedAt) is uptime
	Transitions []Transition
	Probes      []ProbeResult // recent health-check history, newest last

	LeftPrimaryAt time.Time     // when primary was last left; zero while the machine is on it
	Wait          time.Duration // on backup, and primary is left alone for that much longer; 0 = it is live or being tested
	Relapses      int           // how often in a row primary failed again soon after a return; 0 with a Wait: the operator's own switch
}

// Snapshot reads State, LiveRole, StartedAt, the transition history and
// the recent probe history in one hop on the Run goroutine, so the
// fields can't disagree with each other. Like State, the bool is false if
// Run isn't active to answer.
func (d *Daemon) Snapshot(ctx context.Context) (Snapshot, bool) {
	s, out := ask(ctx, d, func(context.Context) Snapshot {
		var s Snapshot
		s.State = d.machine.State()
		s.LiveRole = d.actions.liveRole
		s.StartedAt = d.startedAt
		s.Transitions = make([]Transition, len(d.transitions))
		copy(s.Transitions, d.transitions)
		s.Probes = make([]ProbeResult, len(d.actions.probes))
		copy(s.Probes, d.actions.probes)
		s.LeftPrimaryAt = d.leftPrimaryAt
		s.Relapses = d.machine.relapses
		if s.State != StateTestingRecovery {
			s.Wait = d.machine.waitLeft()
		}
		return s
	})
	return s, out == finished
}

func failoverConfig(c config.FailoverConfig) Config {
	return Config{
		FailuresRequired:          c.FailuresRequired,
		RecoverySuccessesRequired: c.RecoverySuccessesRequired,
		CooldownCycles:            c.CooldownCycles,
		RollbackBackoffSeconds:    c.RollbackBackoffSeconds,
	}
}

// outcome is how far a command had got when its caller stopped waiting for it.
type outcome int

const (
	// notTaken: Run never picked it up -- it was not started, has returned, or
	// was busy for all of the caller's time. Nothing has happened and nothing will.
	notTaken outcome = iota
	// pending: Run has the command, and the caller's time ran out before it was
	// through. It is being carried out, or will be; how it ends nobody is told.
	pending
	finished
)

// ErrPending is ForceSwitch's error for a switch that the daemon has taken and
// not finished in the caller's time. It is not a failure: the switch goes ahead.
var ErrPending = errors.New("failover: the daemon has taken the command and is still carrying it out")

// ask runs fn on Run's own goroutine and returns what it returned, along with
// how far that got before ctx was done. Safe to call from any goroutine.
//
// The result comes back through a channel, and a buffered one: fn used to write
// to the caller's own variables, which a caller that had given up went on to
// read, and return, while Run was still writing them -- and every such caller
// reported "the daemon is not running" of a command that was running.
func ask[T any](ctx context.Context, d *Daemon, fn func(context.Context) T) (T, outcome) {
	var none T
	result := make(chan T, 1) // room for one, so that Run never waits for a caller that has left
	select {
	case d.commands <- daemonCommand{fn: func(ctx context.Context) { result <- fn(ctx) }}:
	case <-ctx.Done():
		return none, notTaken
	}
	select {
	case v := <-result:
		return v, finished
	case <-ctx.Done():
		return none, pending
	}
}

// do is ask for an fn with nothing to return, and reports whether it has run.
// What fn writes is the caller's to read only then; to get something back, ask.
func (d *Daemon) do(ctx context.Context, fn func(context.Context)) bool {
	return d.run(ctx, fn) == finished
}

func (d *Daemon) run(ctx context.Context, fn func(context.Context)) outcome {
	_, out := ask(ctx, d, func(ctx context.Context) struct{} {
		fn(ctx)
		return struct{}{}
	})
	return out
}

// State returns the daemon's current failover state. Safe to call
// concurrently with Run; the second return value is false if Run isn't
// currently active to answer.
func (d *Daemon) State(ctx context.Context) (State, bool) {
	s, out := ask(ctx, d, func(context.Context) State { return d.machine.State() })
	return s, out == finished
}

// ForceSwitch immediately points production at role, bypassing the normal
// failure-counting logic -- for an explicit operator command (CLI/bot),
// not the automatic health-check loop. Switching to backup also arms the
// rollback backoff, so automatic recovery won't undo it on the next tick.
// Safe to call concurrently with Run.
//
// An error is not always "nothing has changed": ErrPending is the answer when
// ctx ran out with the switch under way.
func (d *Daemon) ForceSwitch(ctx context.Context, role Role) error {
	switchErr, out := ask(ctx, d, func(ctx context.Context) error {
		if role == RoleBackup {
			// An explicit operator "run on backup now" always means the
			// actually-configured backup, never a leftover pool
			// substitute from an earlier automatic episode.
			d.actions.endBackupEpisode()
		}
		if err := d.actions.SwitchLiveTo(ctx, role); err != nil {
			return err
		}
		_ = d.actions.StopIsolatedPretest(ctx) // not needed on primary, nor on backup until the wait is over
		if role == RolePrimary {
			d.machine.forcePrimary()
		} else {
			d.machine.forceBackup()
		}
		return nil
	})
	switch out {
	case notTaken:
		return fmt.Errorf("failover: daemon is not running")
	case pending:
		return ErrPending
	}
	return switchErr
}

// ReloadConfig copies fresh's fields into the daemon's live config in
// place. fresh is always an independent object -- never the same pointer
// as d.cfg -- whether it came from a CLI command's own config.Load after a
// SIGHUP, or (CFG-01) from RouterHandler's own independently-loaded copy
// via rebindXray. RouterHandler used to share d.cfg's literal pointer, so
// its direct field writes (setPorts and ~25 others) raced this method's
// *d.cfg = *fresh on this goroutine -- a real data race, go test -race
// catchable. De-aliasing them was the fix; this method's own shallow-copy
// contract didn't need to change, since it was always written to accept
// an independent fresh in the first place. Two derived fields that are
// otherwise only computed at startup get refreshed too:
// realActions.socks (the SOCKS address ProbeLive/ProbeBoth dial,
// cached from Failover.SOCKSPort) and Machine's own copy of the tunable
// failure/recovery counts. Then, as long as a primary is configured
// (Run refuses to start at all without one, so this is really just
// guarding against the config having been cleared out from under a
// still-running daemon), re-applies the current live role --
// restarting only the supervised xray-core child (SwitchLiveTo), not
// this daemon process -- so a changed primary/backup profile, a
// changed port, or any other field GenerateXrayConfig reads (MSS
// clamp, WG transport, adaptive routing, ...) actually takes effect.
// This runs the same whether or not a backup is configured -- a
// single-profile setup needs its live xray-core regenerated on
// reload exactly as much as a failover one does; gating this on
// Backup() != nil too (the behavior through 2026-09-14) silently
// stranded every single-profile reload on the stale pre-reload
// config, "применено на лету" or not. Runs on Run's own goroutine via
// do, serialized with Tick exactly like ForceSwitch, so it can never
// race a health-check probe mid-flight. Safe to call concurrently
// with Run; the return value is false if Run isn't currently active
// to answer (e.g. a reload signal arrived before Run started, or
// after it returned). It is true for a reload that Run has taken and
// not finished in the caller's time: that one is being applied, and
// "restart the daemon to pick it up" would be the wrong thing to say.
//
// A pretest instance that is running gets the fresh config as well. It used
// to keep the server it was started with: when the provider gave a primary
// that had gone down a new address, the subscription brought it here, and the
// daemon went on testing the old one, for as long as that stayed down.
//
// fresh is copied whole before it changes hands (config.Clone), here on the
// caller's goroutine. The assignment below copies fields, and a slice or a
// pointer among them still led to the caller's memory: the bot, which goes on
// using its config, replaced a profile in the array that Tick was reading
// (UpsertProfile), and a call that gave up waiting left fn to read fresh
// while its owner was writing to it.
func (d *Daemon) ReloadConfig(ctx context.Context, fresh *config.Config) bool {
	fresh = fresh.Clone()
	return d.run(ctx, func(ctx context.Context) {
		tunBefore, primaryBefore := d.cfg.TunTransport, primaryKey(d.cfg)
		*d.cfg = *fresh
		if primaryKey(d.cfg) != primaryBefore {
			d.machine.primaryReplaced()
		}
		if d.cfg.TunTransport != tunBefore {
			d.actions.tunTrippedAt.Store(0) // an operator's change of the transport is a fresh attempt
		}
		d.actions.socks = fmt.Sprintf("127.0.0.1:%d", d.cfg.Failover.SOCKSPort)
		d.machine.cfg = failoverConfig(d.cfg.Failover)
		// FAIL-01: d.machine.cfg above already picked up a changed
		// CheckIntervalSeconds, but the health-check ticker keeps firing
		// on its old schedule until reset -- nil while there is no backup
		// to fail over to (single-profile mode has no ticker at all; one
		// made later, see setMode, starts on the interval of its day).
		if d.ticker != nil {
			d.ticker.Reset(d.actions.probeTimeout())
		}
		// Fresh config always wins over an ephemeral pool substitute --
		// if the operator just repointed backup (🔗 Источники, sub_set*),
		// that new choice should apply immediately, not the profile a
		// prior "both slots down" episode happened to land on.
		d.actions.endBackupEpisode()
		if d.cfg.Primary() != nil {
			_ = d.actions.SwitchLiveTo(ctx, d.actions.liveRole)
			if d.actions.pretest != nil {
				d.machine.isolatedSuccesses = 0
				d.machine.startPretest(ctx)
			}
		}
	}) != notTaken
}

// primaryKey tells which server is primary, "" without one.
func primaryKey(cfg *config.Config) string {
	if p := cfg.Primary(); p != nil {
		return p.ImportKey()
	}
	return ""
}

// SetProxyInUse installs the check that tells whether Keenetic's Proxy
// interface points at the production inbound, for the case the config
// flags don't cover -- see realActions.lanInbound. Call before Run.
func (d *Daemon) SetProxyInUse(fn func(ctx context.Context, cfg *config.Config) (bool, error)) {
	d.actions.proxyInUse = fn
}

// InboundOnLAN reports whether the production config last written binds
// all interfaces rather than loopback. Safe to call from any goroutine.
func (d *Daemon) InboundOnLAN() bool { return d.actions.inboundOnLAN.Load() }

// RebindInbound regenerates the production config on the role it is
// already on, so realActions.lanInbound gets asked again -- for when
// Proxy0 has come to point at a loopback-only inbound without anything
// telling the daemon (set up by hand in the web UI with proxy0.enabled
// off, say). A no-op unless production is running and on loopback.
// Reports whether it moved the inbound to all interfaces.
func (d *Daemon) RebindInbound(ctx context.Context) bool {
	rebound, _ := ask(ctx, d, func(ctx context.Context) bool {
		if !d.actions.prod.Running() || d.actions.inboundOnLAN.Load() {
			return false
		}
		return d.actions.SwitchLiveTo(ctx, d.actions.liveRole) == nil && d.actions.inboundOnLAN.Load()
	})
	return rebound
}

// Run starts the production xray-core process on primary and then drives
// the state machine's Tick once per CheckIntervalSeconds, and any
// commands submitted via do (ForceSwitch/State), until ctx is cancelled.
//
// If cfg has no primary/backup configured yet, Run idles instead of
// erroring out -- it logs a hint and waits for ctx to be cancelled. This
// matters because postinst starts the daemon via init.d immediately on
// install, before the user has ever had a chance to run `keenetic-xray
// setup`; erroring out here made that startup exit almost instantly,
// which made the init script's post-start "is it still running" check
// report failure and the whole opkg installation register as failed --
// confirmed on real hardware. A config change from a CLI command applies
// live, via ReloadConfig -- see cmd/keenetic-xray's
// signalDaemonReload/applyDaemonChange, which SIGHUPs this process's
// pidfile after saving -- and that goes for the first `setup` and for a
// backup added later as well: Run moves on from idling to supervising the
// primary, and from that to health checks (setMode), as the config comes
// to name a primary and a backup.
func (d *Daemon) Run(ctx context.Context) error {
	// Before anything of ours is started, and also with nothing to start.
	StopLeftovers(d.actions.paths, d.cfg, func(format string, a ...any) {
		fmt.Printf("failover: "+format+"\n", a...)
	})
	// Whichever way this ends. Without a primary, too: a `setup` that comes while
	// it waits for one has production started (ReloadConfig), and stopping the
	// daemon used to leave that xray running -- after every fresh install.
	defer d.actions.stopAll()

	if d.cfg.Primary() == nil {
		fmt.Println("failover: no primary profile configured yet -- run `keenetic-xray setup`")
		// FAIL-01: still serve do()-routed commands here instead of a bare
		// <-ctx.Done() -- Snapshot/ForceSwitch/ReloadConfig used to hang
		// until the caller's own timeout whenever they arrived before a
		// primary was configured (rebindXray already has a
		// restartDaemonDetached fallback for exactly this gap, so it was
		// needless latency, not a true deadlock). This is also what lets
		// a ReloadConfig that brings in a primary for the first time
		// actually call SwitchLiveTo (its own existing `if
		// d.cfg.Primary() != nil` branch) and start production right
		// away, rather than only taking effect after a manual restart.
		//
		// And once it has, Run goes on from here. It used to stay in this
		// loop for good: production was up, and nothing ever checked it.
		for d.cfg.Primary() == nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case cmd := <-d.commands:
				cmd.fn(ctx)
			}
		}
	}

	if !d.actions.started { // unless the reload that brought the primary has started it
		if err := d.startProduction(ctx); err != nil {
			return err
		}
	}
	d.emit(Event{At: time.Now(), Kind: EventDaemonStart})

	// Single-profile mode: no backup (or backup == primary) -> just keep
	// the one instance up, no health-check ticker, no isolated pretest.
	// Failover has nothing to fail over to; running the pretest would
	// only spin a second xray for the same server (wasteful on a small
	// router).
	//
	// Whether that mode is over gets looked at after every command (setMode),
	// a reload being one. It used to be decided here, once: a backup added
	// later by `setup`, a subscription or the bot was applied "on the fly, no
	// restart needed", and the daemon went on supervising the primary with no
	// health checks at all -- the owner had a backup, and nothing that would
	// ever switch to it.
	if !d.failsOver() {
		fmt.Println("failover: single profile (no backup) -- supervising primary, no automatic switching")
	}
	defer d.stopTicker()
	for {
		d.setMode()
		var tick <-chan time.Time // nil, and so never ready, without a ticker
		if d.ticker != nil {
			tick = d.ticker.C
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick:
			if d.ticks() {
				d.machine.Tick(ctx)
			}
		case cmd := <-d.commands:
			cmd.fn(ctx)
		}
	}
}

// failsOver reports whether there is anything to fail over to: a backup that is
// not the primary itself.
func (d *Daemon) failsOver() bool {
	return d.cfg.Primary() != nil && d.cfg.Backup() != nil && d.cfg.BackupIndex != d.cfg.PrimaryIndex
}

// ticks reports whether a tick is for the machine. Not when the backup has been
// taken away and production rests on the primary: a failure then would begin an
// episode with nothing to fail over to -- a "switch" to the primary itself
// (`setup` without a backup sets BackupIndex to PrimaryIndex), a second xray to
// test it, and then a server from the pool that the owner has just taken out of
// use. An episode already under way is seen through to its end.
func (d *Daemon) ticks() bool {
	return d.failsOver() || d.machine.State() != StateActivePrimary
}

// setMode starts the health checks once the config has come to name a backup.
// Runs on Run's goroutine.
//
// One way only. With the backup taken away again the ticker stays: the machine
// may be in the middle of an episode, with production on the very server that
// is gone from the config, and it is the ticks that bring it back to the
// primary by the usual road -- tested first, confirmed after. What it no longer
// gets then is a tick to begin a new one with (ticks).
func (d *Daemon) setMode() {
	if d.ticker == nil && d.failsOver() {
		d.ticker = time.NewTicker(d.actions.probeTimeout())
		fmt.Println("failover: a backup is configured -- health checks on, switching automatically")
	}
}

func (d *Daemon) stopTicker() {
	if d.ticker != nil {
		d.ticker.Stop()
		d.ticker = nil
	}
}

// startRetryMin and startRetryMax bound startProduction's backoff; vars
// so tests can shrink them.
var (
	startRetryMin = 5 * time.Second
	startRetryMax = time.Minute
)

// startProduction brings the primary's production instance up, retrying
// with a growing pause rather than giving up.
//
// A failed first start used to return from Run -- and with it end the
// whole daemon, bot and reconcile included -- over things as fixable as
// a missing xray-core binary (2026-09-27 external review, BOOT-03). The
// router was then left with no daemon at all, and nothing but SSH to find
// out why. (The other example of that review, a port still held by an
// orphaned xray, is what Run's StopLeftovers is for.) Now the daemon
// stays up, keeps serving commands while it waits -- so the bot can
// still install the core or switch profile, and a ReloadConfig can land
// -- and tries again. Returns nil once production is up, or ctx's error.
//
// Up by whatever means: a command served in the wait may have started it --
// a reload with the fault mended, an operator's switch to backup -- and the
// next attempt here used to restart it on primary regardless.
func (d *Daemon) startProduction(ctx context.Context) error {
	wait := startRetryMin
	for {
		err := d.actions.SwitchLiveTo(ctx, RolePrimary)
		if err == nil {
			return nil
		}
		fmt.Printf("failover: starting production instance: %v -- retrying in %s\n", err, wait)
		timer := time.NewTimer(wait)
	waiting:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case cmd := <-d.commands:
				cmd.fn(ctx)
				if d.actions.started {
					timer.Stop()
					return nil
				}
			case <-timer.C:
				break waiting
			}
		}
		wait = min(wait*2, startRetryMax)
	}
}
