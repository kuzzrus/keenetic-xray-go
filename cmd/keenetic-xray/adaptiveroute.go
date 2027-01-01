package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/featuredeps"
	"github.com/kuzzrus/keenetic-xray-go/internal/georanges"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
	"github.com/kuzzrus/keenetic-xray-go/internal/knownranges"
	"github.com/kuzzrus/keenetic-xray-go/internal/l7capture"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// inertExclusionWarnInterval is how often warnIfExclusionInert repeats
// itself while the condition persists.
const inertExclusionWarnInterval = 10 * time.Minute

// exclusionLookupFor returns the ExcludedRangeLookup clsCfg should carry
// for cfg's current DisableRussianExclusion setting (AR-06) -- pulled out
// as its own pure function so this decision is unit-testable without a
// real router: adaptiveRouteClassifyLoop's own loop body is gated behind
// keenetic.Available(), unreachable in this dev/CI environment.
func exclusionLookupFor(cfg *config.Config) func(string) (string, bool) {
	if cfg.AdaptiveRoute.DisableRussianExclusion {
		return nil
	}
	return georanges.Lookup
}

// exclusionOverlapFor is exclusionLookupFor's block-level counterpart --
// what ClrBlockPromote consults before widening a block into the tunnel
// (see classifier.Config.ExcludedRangeOverlap). Driven by the same
// DisableRussianExclusion setting, and deliberately a separate function
// of it rather than a bool threaded through one: keeping the two wired
// independently means neither can be left behind when the other is
// updated, which is exactly how the per-tick refresh came to be missing
// ExcludedRangeLookup for a while (AR-06).
func exclusionOverlapFor(cfg *config.Config) func(string) bool {
	if cfg.AdaptiveRoute.DisableRussianExclusion {
		return nil
	}
	return georanges.Overlaps
}

// warnIfExclusionInert says so, in the log the operator actually reads,
// when the Russian-exclusion veto is switched on but has no data behind
// it and is therefore doing nothing at all.
//
// Exists because that exact state went unnoticed for a day (2026-09-16):
// georanges' first fetch timed out, the table stayed empty,
// ExcludedRangeLookup matched nothing, and Russian addresses kept being
// promoted -- while everything *looked* configured and working. The one
// "refresh failed" line scrolls out of `keenetic-xray logs` within
// minutes on a router where xray logs every connection, so a single
// failure message at startup is not enough on its own: a silent safety
// feature has to keep saying it is silent.
func warnIfExclusionInert(clsCfg *classifier.Config, lastWarn *time.Time, logf func(string, ...any)) {
	if clsCfg.ExcludedRangeLookup == nil || georanges.CurrentLen() > 0 {
		return
	}
	if time.Since(*lastWarn) < inertExclusionWarnInterval {
		return
	}
	*lastWarn = time.Now()
	logf("adaptive-route: ВНИМАНИЕ — исключение российских адресов включено, но список не загружен, " +
		"вето сейчас не действует (georanges ещё качается или источник недоступен)")
}

// adaptiveRouteIPSet is the one ipset internal/adaptiveroute's REDIRECT
// rule matches against (internal/adaptiveroute.RedirectSetName -- shared
// with internal/botcontrol's bot screen for the same feature, so both
// point at the exact same set). Unlike upstream Susanin's four (test/ok
// x tcp/udp), this project doesn't need the kernel to distinguish
// test-tier from ok-tier membership -- both need the same REDIRECT
// treatment, and internal/classifier's own State (test/ok/cooldown) is
// what actually tracks which tier an address is in. See
// internal/classifier's package doc comment.
const adaptiveRouteIPSet = adaptiveroute.RedirectSetName

// classifyInterval is how often adaptiveRouteClassifyLoop scans conntrack
// and runs FAST/SOFT/JUDGE. Upstream uses three separate knobs (fast/
// soft/judge_interval, defaulting to 1-2s each); one shared interval is
// simpler and the difference isn't meaningful for what this catches.
//
// 500ms, not upstream's 1-2s: found live on hardware (2026-09-15) that
// the original 2s made a first, cold app launch (Speedtest especially)
// visibly fail before the classifier ever got a chance to react -- a
// SYN's own first retransmit is already ~1s in, so a 2s tick could add
// another full second-plus on top before FAST even looks, well past
// what an impatient app waits for on its first attempt. A relaunch
// then "worked" only because the destination was already promoted by
// then, not because anything was actually fixed. Ticking 4x faster
// directly cuts that reaction latency without changing any detection
// threshold -- nothing becomes a more trigger-happy false positive,
// the same conditions just get checked for sooner. Affordable: a
// conntrack scan measured at 0.01s for 435 entries, nowhere near
// expensive enough to need a slower cadence for its own sake.
const classifyInterval = 500 * time.Millisecond

// healthCheckInterval/healthFailThreshold gate adaptive routing's own
// fail-open to DIRECT: no upstream Susanin equivalent, added 2026-09-15
// after comparing against Fiark/susanin (a sibling project for MikroTik
// RouterOS -- see docs/HANDOFF-susanin.md), which fails open exactly
// this way rather than keep sending already-confirmed-good traffic into
// a dead tunnel. Without this, a single-profile router (no backup to
// fail over to -- see PRs #167/#171-#174's whole theme today) whose
// live egress goes down would leave every redirected destination
// hanging against dead outbound indefinitely, worse than DIRECT would
// have been. Dual-profile routers are naturally covered by failover
// switching to backup already (the dokodemo-door inbound's single
// default outbound rides whatever's newly live) -- this specifically
// closes the no-backup gap, though it applies either way.
//
// 15s / 2 consecutive failures before tripping: frequent enough that an
// outage is caught quickly, not so frequent it hammers the live proxy
// with synthetic requests; 2 rather than 1 so a single slow/rate-limited
// probe doesn't trip it on its own (same reasoning ProbeOptions.Retries
// already applies within one probe attempt). Recovery only needs a
// single successful probe -- staying failed-open a little too long
// after the tunnel is back just delays redirects resuming, whereas
// staying "still redirecting" too long during a real outage means more
// hung connections, so the asymmetry is deliberate.
const (
	healthCheckInterval = 15 * time.Second
	healthFailThreshold = 2
	// Under healthCheckInterval, so that a failover result is not older than
	// our own would be; over the failover daemon's default 10s, so that there
	// is one. (That one result is not counted twice is xrayctl.TakeLiveProbe's
	// doing: the age alone did not see to it.)
	sharedProbeMaxAge = healthCheckInterval - time.Second
)

// adaptiveRouteFailedOpen mirrors adaptiveRouteHealthCheck's loop-local
// failedOpen for the one consumer outside adaptiveRouteClassifyLoop's own
// goroutine: reconcileAdaptiveRoute (driven by routerReconcileLoop, a
// separate goroutine, every couple of minutes and on-demand via the ndm
// SIGUSR1 hook). AR-09: reconcile's own "is REDIRECT in place" check
// can't distinguish a deliberate fail-open clear from the firmware having
// just dropped the rule on its own -- without this, reconcile silently
// undid an active emergency fail-open within its own next cycle (at most
// ~2 minutes, or immediately if SIGUSR1 fires in between), re-redirecting
// traffic into a tunnel already confirmed dead. Package-level and atomic
// since the two goroutines have no other shared state today; the
// loop-local bool stays as the classify loop's own fast, no-atomic-needed
// check for its own single-goroutine use.
var adaptiveRouteFailedOpen atomic.Bool

// adaptiveRouteOpTimeout bounds every individual ipset/iptables/conntrack
// call adaptiveRouteClassifyLoop's own goroutine makes directly
// (applyAdaptiveRouteActions; adaptiveRouteHealthCheck's recovery path
// uses a longer budget of its own, see there) -- that same goroutine
// also drives the classify ticker and the health-check ticker
// (everything in its select loop runs sequentially), so an unbounded
// external call hanging here doesn't just fail one action, it silently
// freezes classification, health-checking, and logging for as long as
// the hang lasts, with nothing to notice or recover. Found live on
// hardware (2026-09-15): right after a wide known-range promotion swept
// a burst of previously-untracked traffic into the redirect, both the
// daemon's own live log and actual routing appeared to hang -- a
// restart was the only way to recover. 5s is generous for what should
// normally be a single-digit-millisecond ipset/conntrack call, while
// still keeping the loop's own 500ms classifyInterval meaningfully
// self-healing instead of stuck indefinitely on one bad call.
const adaptiveRouteOpTimeout = 5 * time.Second

// transportAdaptive is `keenetic-xray transport adaptive {show|on|off|flush|
// list|excluded|exclude|include|check|names}` -- Susanin Phase 2's native per-IP
// adaptive routing (see docs/HANDOFF-susanin.md): a conntrack classifier
// (internal/classifier) feeding an iptables REDIRECT rule
// (internal/adaptiveroute) into xray's dokodemo-door inbound, riding
// whatever vless/naive profile is already the live egress. list shows what
// is redirected and why; exclude/include/excluded manage the operator's
// never-route list (adaptiveroute.Exclusions); check switches the direct checks;
// names lists the sites that are remembered as blocked, and switches that.
func transportAdaptive(cfg *config.Config, args []string) error {
	action := "show"
	if len(args) > 0 {
		action = args[0]
	}
	switch action {
	case "show":
		printTransport(cfg)
		return nil
	case "on":
		return adaptiveRouteOn(cfg)
	case "off":
		return adaptiveRouteOff(cfg)
	case "flush":
		return adaptiveRouteFlush()
	case "list":
		return adaptiveRouteList(cfg)
	case "excluded":
		return adaptiveRouteExcluded()
	case "exclude":
		return adaptiveRouteExclude(args[1:])
	case "include":
		return adaptiveRouteInclude(args[1:])
	case "check":
		return adaptiveRouteCheck(cfg, args[1:])
	case "names":
		return adaptiveRouteNames(cfg, args[1:])
	default:
		return fmt.Errorf("usage: keenetic-xray transport adaptive {show|on|off|flush|list|excluded|exclude <ip|cidr|site>...|include <ip|cidr|site>...|check <on|off>|names [on|off]}")
	}
}

func adaptiveRouteOn(cfg *config.Config) error {
	// The bot has always refused this; here it was a line of warning after the
	// fact. Two redirects of the same connections into two places.
	if botcontrol.SusaninConfigured(context.Background()) {
		return errors.New("аддон susanin настроен — сначала отключите его (keenetic-xray addon remove susanin): оба делают одно и то же разными правилами и мешают друг другу")
	}
	if !keenetic.Available() {
		return fmt.Errorf("ndmc не найден — адаптивная маршрутизация работает только на роутере Keenetic")
	}
	// First, and with its own time budget: installing a package can take
	// minutes, the rest of this function a few seconds. iptables and ipset are
	// required; conntrack is a warning -- without it the redirect still works
	// for new connections, only an already-open flow's immediate re-route
	// degrades (see internal/keenetic/conntrack.go's doc comment).
	if err := ensureFeatureDeps(featuredeps.AdaptiveRouting); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	iface, subnet, err := adaptiveRouteLAN(ctx, cfg)
	if err != nil {
		return err
	}
	opts := adaptiveroute.RedirectOptions{
		SetName:       adaptiveRouteIPSet,
		Port:          cfg.AdaptiveRoute.EffectivePort(),
		LANInterfaces: []string{iface},
	}
	if redirectIsUpToDaemon(cfg) {
		if !adaptiveroute.RedirectInPlace(ctx, opts) {
			fmt.Println("правила перенаправления сейчас нет: демон поставит его сам в течение пары минут, если туннель отвечает")
		}
	} else {
		if err := adaptiveroute.EnsureIPSet(ctx, adaptiveRouteIPSet); err != nil {
			return fmt.Errorf("создание ipset: %w", err)
		}
		if err := adaptiveroute.EnsureRedirect(ctx, opts); err != nil {
			return fmt.Errorf("установка REDIRECT: %w", err)
		}
	}

	return switchAdaptiveOn(cfg, fmt.Sprintf("%s (LAN %s)", iface, subnet), bufio.NewReader(os.Stdin))
}

// redirectIsUpToDaemon: adaptive routing is on already and the daemon runs. It
// takes the redirect out while the tunnel is dead (adaptiveRouteFailedOpen, which
// this process cannot see) and would not take out one that is put back from here.
func redirectIsUpToDaemon(cfg *config.Config) bool {
	if !cfg.AdaptiveRoute.Enabled {
		return false
	}
	_, err := runningDaemonPID()
	return err == nil
}

// switchAdaptiveOn is the rest of adaptiveRouteOn, once the redirect is in place on
// lan. What it turns on is what the bot's button does.
func switchAdaptiveOn(cfg *config.Config, lan string, in *bufio.Reader) error {
	ctx := context.Background()
	restart, notes, err := botcontrol.SwitchAdaptiveOn(ctx, cfg, configPath(),
		func() error {
			dctx, cancel := context.WithTimeout(ctx, featuredeps.Timeout)
			defer cancel()
			return featureEnsureRequired(dctx, featuredeps.L7SNI).Err()
		},
		func() error { return reconcileL7SNIHook(ctx, cfg, func(string, ...any) {}) })
	if err != nil {
		return err
	}
	fmt.Printf("адаптивная маршрутизация включена: %s, xray слушает :%d%s\n", lan, cfg.AdaptiveRoute.EffectivePort(), notes)
	fmt.Println("⚠️ параллельно с аддоном susanin не запускать — тот же смысл, конфликтующий дата-плейн")
	if restart {
		fmt.Println("узнавать сайты по имени (L7 SNI) роутер начнёт после перезапуска демона")
		if !offerDaemonRestart(in) && signalDaemonReload() {
			fmt.Println("остальное применено на лету")
		}
		return nil
	}
	applyDaemonChange(in, true)
	return nil
}

// adaptiveRouteOff also flushes the ipset, not just the REDIRECT rule --
// found live (2026-09-15) that without this, "off" left every already-
// confirmed address (an individual entry carries up to
// AdaptiveRoute.EffectiveOKTTL(), 6h by default -- see
// adaptiveroute.AddIP's doc comment) sitting in the set, ready to start
// redirecting again the instant "on" re-adds the REDIRECT rule, even
// addresses that were false positives. A bare off/on toggle silently
// undid nothing.
//
// Deliberately does NOT also clear the classifier's own persisted state
// the way adaptiveRouteFlush does: while AdaptiveRoute.Enabled is false,
// adaptiveRouteClassifyLoop's own ticker branch is a no-op (see its
// `!cfg.AdaptiveRoute.Enabled` check), so a stale in-memory belief just
// sits frozen and harmless until re-enabled -- no redirecting actually
// happens either way while off, which is exactly what "off" promises.
// It only matters again once switched back on, which is what
// adaptiveRouteFlush is for.
//
// The site names go off with it, as they came on with it: with nothing left to
// redirect, they would only cost the router work. The config is saved first: the
// classifier and the periodic repair of the rules read it from disk, and would put
// back what is taken out here.
func adaptiveRouteOff(cfg *config.Config) error {
	names := cfg.L7SNI.Enabled
	cfg.AdaptiveRoute.Enabled, cfg.L7SNI.Enabled = false, false
	if err := cfg.Save(configPath()); err != nil {
		return err
	}
	if keenetic.Available() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := adaptiveroute.ClearRedirect(ctx); err != nil {
			fmt.Printf("предупреждение: не удалось убрать REDIRECT-правило: %v\n", err)
		}
		if err := adaptiveroute.Flush(ctx, adaptiveRouteIPSet); err != nil {
			fmt.Printf("предупреждение: не удалось очистить список адресов: %v\n", err)
		}
		if names {
			if err := l7capture.ClearRules(ctx); err != nil {
				fmt.Printf("предупреждение: не удалось убрать NFLOG-правила: %v\n", err)
			}
		}
	}
	fmt.Println("адаптивная маршрутизация выключена")
	applyDaemonChange(bufio.NewReader(os.Stdin), true)
	return nil
}

// adaptiveRouteFlush clears every address/subnet currently redirected,
// without touching AdaptiveRoute.Enabled or the REDIRECT rule itself --
// for when the feature should stay on, but accumulated state (stale
// entries surviving a daemon restart or an off/on toggle; or an ordinary
// false positive that got stuck in the OK tier, see docs/HANDOFF-
// susanin.md) needs clearing right now instead of waiting out each
// entry's own TTL.
//
// Also marks the classifier's own persisted state for a reset and
// restarts the daemon -- found live (2026-09-15) that a bare ipset
// flush isn't enough on its own: the *running* classifier's in-memory
// state (loaded once, at daemon startup, into
// adaptiveRouteClassifyLoop's own local variable -- see that function)
// still believes every flushed address is confirmed, and JUDGE only
// re-adds a confirmed address to the ipset once it's close to its own
// TTL expiry (up to AdaptiveRoute.EffectiveOKTTL(), 6h by default, for
// an individual address; up to 30 minutes for a block). Left alone,
// that mismatch silently suppresses re-promotion of exactly the ranges
// that were working fine before the flush, for as long as each one's
// own TTL allows -- observed live as "nothing loads" even though
// individual addresses were visibly being caught fresh in the log.
//
// AR-10: the state file itself is handled via
// adaptiveRouteResetMarkerPath, not a direct os.Remove here, for the
// same reason internal/botcontrol's own adaptiveRouteFlush already
// uses that marker instead (see its doc comment) -- this process's own
// os.Remove would race the still-running daemon's periodic save (every
// 5 minutes, see adaptiveRouteClassifyLoop): offerDaemonRestart below
// waits on an interactive confirmation, and a save landing in that
// window would silently recreate the very file this call just deleted,
// with the same stale state, before the restart the operator is about
// to confirm ever happens. adaptiveRouteClassifyLoop's own startup
// already honors this marker (added for the bot's path, reused here
// unchanged) -- only the writer needed to change.
func adaptiveRouteFlush() error {
	if !keenetic.Available() {
		return fmt.Errorf("ndmc не найден — адаптивная маршрутизация работает только на роутере Keenetic")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := adaptiveroute.Flush(ctx, adaptiveRouteIPSet); err != nil {
		return fmt.Errorf("очистка ipset: %w", err)
	}
	if err := os.WriteFile(adaptiveRouteResetMarkerPath(), nil, 0o644); err != nil {
		fmt.Printf("предупреждение: не удалось пометить состояние классификатора на сброс: %v\n", err)
	}
	fmt.Println("адаптивная маршрутизация: список перенаправляемых адресов и состояние классификатора очищены")
	// Not applyDaemonChange: its first try (SIGHUP -> live xray/failover
	// config reload) would report "applied, no restart needed" while
	// leaving the classifier's in-memory state (the actual point of this
	// command) completely untouched -- go straight to offering a real
	// restart instead.
	offerDaemonRestart(bufio.NewReader(os.Stdin))
	return nil
}

// adaptiveRouteLAN resolves the LAN interface (real kernel device name,
// for the REDIRECT rule's -i match) and client subnet (for the
// classifier's from-LAN check). The subnet is cfg.AdaptiveRoute.LANSubnet
// verbatim if set, else the network of the router's own detected LAN IP
// with the mask the kernel has for it (keenetic.LANSubnet). It used to be
// a /24 around that address whatever the mask: the clients of a wider
// network that were outside it got redirected without anybody watching
// how their connections fared.
func adaptiveRouteLAN(ctx context.Context, cfg *config.Config) (iface string, subnet *net.IPNet, err error) {
	iface, err = keenetic.LANInterfaceOSName(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("определение LAN-интерфейса: %w", err)
	}
	if cfg.AdaptiveRoute.LANSubnet != "" {
		_, n, perr := net.ParseCIDR(cfg.AdaptiveRoute.LANSubnet)
		if perr != nil {
			return "", nil, fmt.Errorf("lan_subnet %q: %w", cfg.AdaptiveRoute.LANSubnet, perr)
		}
		servedLAN.Store(&lanSeen{iface: iface, subnet: n})
		return iface, n, nil
	}
	ip, err := keenetic.LANIP(ctx, cfg.Proxy0.LANIP)
	if err != nil {
		return "", nil, fmt.Errorf("определение LAN IP: %w", err)
	}
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return "", nil, fmt.Errorf("LAN IP %q: не IPv4", ip)
	}
	subnet = keenetic.LANSubnet(v4)
	seen := &lanSeen{iface: iface, subnet: subnet}
	for _, n := range keenetic.InterfaceSubnets(iface) {
		if n.String() != subnet.String() {
			seen.also = append(seen.also, n)
		}
	}
	servedLAN.Store(seen)
	return iface, subnet, nil
}

// lanSeen is the home network as adaptiveRouteLAN last found it.
type lanSeen struct {
	iface  string
	subnet *net.IPNet
	// also is the other networks that the interface has an address in: a
	// second range on the home segment. Their devices come in by the same
	// interface, so the redirect rule is for them as well, and they used to
	// be redirected with nobody watching how their connections fared -- the
	// /22 story again, see adaptiveRouteLAN. None where lan_subnet says which
	// network to look after.
	also []*net.IPNet
}

// subnets is all of them, the router's own first.
func (l *lanSeen) subnets() []*net.IPNet {
	return append([]*net.IPNet{l.subnet}, l.also...)
}

// servedLAN is the latest of them. The reconcile loop asks every two minutes
// and whenever the router reports a change of its interfaces, so this is how
// the classifier and the L7 capture, which asked once at their start, come to
// hear that the LAN has another address or another mask now: they used to
// look at the old network until the daemon was restarted.
var servedLAN atomic.Pointer[lanSeen]

// is reports whether l is this interface and these networks.
func (l *lanSeen) is(iface string, subnets []*net.IPNet) bool {
	return l.iface == iface && slices.EqualFunc(l.subnets(), subnets, func(a, b *net.IPNet) bool { return a.String() == b.String() })
}

// serves reports whether the redirect applies to what src sends: the rule is
// for the LAN interface alone, so a guest network or a second segment is not
// served, and neither is the classifier looking at their connections. With
// nothing known yet everybody is taken for served, as before.
func (l *lanSeen) serves(src net.IP) bool {
	return l == nil || slices.ContainsFunc(l.subnets(), func(n *net.IPNet) bool { return n.Contains(src) })
}

// String is the networks, for a message.
func (l *lanSeen) String() string {
	var names []string
	for _, n := range l.subnets() {
		names = append(names, n.String())
	}
	return strings.Join(names, ", ")
}

// applyAdaptiveRouteAtStartup brings up Susanin Phase 2's dataplane
// (ipset + REDIRECT) when the daemon starts, same best-effort pattern as
// applyProxy0AtStartup/applyWGTransportAtStartup. The classifier itself
// starts separately (adaptiveRouteClassifyLoop) -- this is only the
// dataplane xray's inbound needs to actually receive anything.
func applyAdaptiveRouteAtStartup(cfg *config.Config, logf func(string, ...any)) {
	if !cfg.AdaptiveRoute.Enabled || !keenetic.Available() {
		return
	}
	// The required needs of adaptiveRouteOn, under their own 30 s: this runs on
	// the daemon's startup path, which waits for it before the failover loop and
	// the bot start, so an install that cannot finish in that time is given up on
	// (the next explicit `transport adaptive on` retries it). A separate context
	// from the dataplane's below: a slow opkg must not leave them an expired one.
	// The optional conntrack is tried once, in the background, afterwards.
	dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
	deps := featureEnsureRequired(dctx, featuredeps.AdaptiveRouting)
	dcancel()
	for _, line := range deps.Lines("", "") {
		logf("adaptive-route: %s", line)
	}
	if err := deps.Err(); err != nil {
		logf("adaptive-route: not starting: %v", err)
		return
	}
	ensureOptionalInBackground(featuredeps.AdaptiveRouting, "adaptive-route", logf)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	iface, _, err := adaptiveRouteLAN(ctx, cfg)
	if err != nil {
		logf("adaptive-route: LAN detection failed: %v", err)
		return
	}
	if err := adaptiveroute.EnsureIPSet(ctx, adaptiveRouteIPSet); err != nil {
		logf("adaptive-route: ipset create failed: %v", err)
		return
	}
	if err := adaptiveroute.EnsureRedirect(ctx, adaptiveroute.RedirectOptions{
		SetName:       adaptiveRouteIPSet,
		Port:          cfg.AdaptiveRoute.EffectivePort(),
		LANInterfaces: []string{iface},
	}); err != nil {
		logf("adaptive-route: REDIRECT setup failed: %v", err)
		return
	}
	logf("adaptive-route: %s -> xray :%d", iface, cfg.AdaptiveRoute.EffectivePort())
}

// adaptiveRouteClassifyLoop runs Susanin Phase 2's classifier
// continuously while cfg.AdaptiveRoute.Enabled: scans conntrack, runs
// FAST/SOFT/JUDGE plus block-promotion (internal/classifier -- pure
// logic), and carries out whatever Actions come back via
// internal/adaptiveroute (ipset) and internal/keenetic (conntrack -D).
// Runs on its own ticker, independent of routerReconcileLoop's 2-minute
// cadence -- this needs to run every couple of seconds to mean anything.
//
// LAN subnet/interface are resolved on the first tick after the feature
// is (re-)found enabled. Resolving them again on every tick would cost an
// ndmc call twice a second; the reconcile loop does that every two minutes
// and on a change of the router's interfaces anyway, and what it finds is
// taken over here (servedLAN).
func adaptiveRouteClassifyLoop(ctx context.Context, logf func(string, ...any)) {
	statePath := adaptiveRouteStatePath()
	state := loadAdaptiveState(statePath, adaptiveRouteResetMarkerPath(), func() error {
		if cfg, err := config.Load(configPath()); err != nil || !cfg.AdaptiveRoute.Enabled || !keenetic.Available() {
			return nil // switching it off has emptied the set already
		}
		fctx, cancel := context.WithTimeout(ctx, adaptiveRouteOpTimeout)
		defer cancel()
		return adaptiveroute.Flush(fctx, adaptiveRouteIPSet)
	}, logf)
	var clsCfg *classifier.Config
	lanIface := ""
	healthFails := 0
	failedOpen := false
	var inertWarnedAt time.Time

	// The operator's never-route list (adaptive-exclude.txt next to
	// config.json). Re-read by mtime, so an edit from the bot, SSH or by hand
	// is live within a tick; prevExcluded is only there to stay quiet about a
	// list that was empty and still is.
	cfgWatch := &config.Watcher{Path: configPath()}
	exclWatch := &adaptiveroute.ExclusionsWatcher{Path: adaptiveroute.ExclusionsPath(configPath())}
	prevExcluded := 0
	snapshotPath := adaptiveRouteSnapshotPath()
	seedAdaptiveNotes(state, time.Now())
	checks, sites := newDirectChecks(), newSiteMemory(clientNames)

	t := time.NewTicker(classifyInterval)
	defer t.Stop()
	save := time.NewTicker(5 * time.Minute)
	defer save.Stop()
	health := watchEgress(ctx) // asks on a goroutine of its own; here only the answer is acted on
	defer health.Stop()
	summary := time.NewTicker(adaptiveSummaryInterval)
	defer summary.Stop()

	for {
		select {
		case <-ctx.Done():
			_ = classifier.SaveState(statePath, state)
			return
		case <-health.C:
			adaptiveRouteHealthCheck(ctx, &healthFails, &failedOpen, logf)
			continue
		case <-save.C:
			_ = classifier.SaveState(statePath, state)
			continue
		case <-summary.C:
			if line, ok := adaptiveSummaryLine(time.Now()); ok {
				logf("%s", line)
			}
			continue
		case r := <-checks.results:
			if cfg, err := cfgWatch.Get(); err != nil || !cfg.AdaptiveRoute.Enabled || failedOpen {
				continue // switched off, or failed open, while it was under way
			}
			now := time.Now()
			if line := noteDirectCheck(r, now); line != "" {
				logf("%s", line)
			}
			applyAdaptiveRouteActions(ctx, classifier.ClrChecked(clsCfg, state, r, now), logf)
			continue
		case h := <-sites.names.heard:
			if cfg, err := cfgWatch.Get(); err != nil || !cfg.AdaptiveRoute.Enabled || failedOpen {
				continue
			}
			applyAdaptiveRouteActions(ctx, classifier.ClrNamed(clsCfg, state, h, time.Now()), logf)
			continue
		case <-t.C:
		}

		cfg, err := cfgWatch.Get()
		if err != nil || !cfg.AdaptiveRoute.Enabled || !keenetic.Available() {
			sites.off()
			continue
		}
		if failedOpen {
			// The live egress is unhealthy (see adaptiveRouteHealthCheck)
			// -- REDIRECT is already cleared, so there's nothing to catch
			// new destinations *into* right now. Keep classifying nothing
			// rather than accumulating Actions that would just be redone
			// once the health check re-asserts the dataplane.
			continue
		}

		if clsCfg == nil {
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			iface, subnet, rerr := adaptiveRouteLAN(rctx, cfg)
			cancel()
			if rerr != nil {
				logf("adaptive-route: classifier LAN detection failed: %v", rerr)
				continue
			}
			c := classifier.DefaultConfig()
			c.LANSubnets = []*net.IPNet{subnet}
			// knownranges.Lookup reads whatever table knownRangesRefreshLoop
			// currently has loaded (cmd/keenetic-xray/knownranges.go) --
			// wiring the function reference once here is enough, no need
			// to re-set it as the table itself refreshes in the background.
			c.KnownRangeLookup = knownranges.Lookup
			// ExcludedRangeLookup is set below, in the per-tick refresh
			// alongside OKTTL/BlockThreshold (AR-06) -- unlike
			// KnownRangeLookup just above, DisableRussianExclusion is a
			// live settings toggle, so it can't just be wired once here.
			clsCfg, lanIface = &c, iface
			logf("adaptive-route: classifier started (LAN subnet %s)", subnet)
		}
		// Re-applied every tick. The LAN first, when the reconcile loop
		// has found another one than this loop started with. OKTTL is meant to
		// be live-tunable from the bot's TTL buttons, and cfg itself is
		// already checked for changes above on every tick anyway, so this
		// is free and makes a changed setting apply within one tick
		// instead of needing clsCfg rebuilt (which only happens on
		// AdaptiveRoute.Enabled going false then true again).
		if lan := servedLAN.Load(); lan != nil && !lan.is(lanIface, clsCfg.LANSubnets) {
			logf("adaptive-route: the LAN is %s on %s now (was %v on %s)", lan, lan.iface, clsCfg.LANSubnets, lanIface)
			clsCfg.LANSubnets, lanIface = lan.subnets(), lan.iface
		}
		clsCfg.RedirectPort = uint(cfg.AdaptiveRoute.EffectivePort())
		clsCfg.OKTTL = cfg.AdaptiveRoute.EffectiveOKTTL()
		clsCfg.BlockThreshold = cfg.AdaptiveRoute.EffectiveBlockThreshold()
		clsCfg.KnownRangeMinPrefixBits = cfg.AdaptiveRoute.EffectiveKnownRangeMinPrefixBits()
		// AR-06: DisableRussianExclusion is a live settings toggle too
		// (same as OKTTL/BlockThreshold just above), but until now this
		// mirrored only the initial clsCfg==nil build above, not this
		// per-tick refresh -- flipping it in the bot without a full
		// daemon restart (AdaptiveRoute.Enabled off/on again) silently
		// did nothing.
		clsCfg.ExcludedRangeLookup = exclusionLookupFor(cfg)
		clsCfg.ExcludedRangeOverlap = exclusionOverlapFor(cfg)
		warnIfExclusionInert(clsCfg, &inertWarnedAt, logf)
		checks.settings(cfg, clsCfg)
		sites.settings(cfg, clsCfg)

		now := time.Now()

		// The never-route list goes first: hand it to the classifier so none
		// of this tick's detectors can pick an excluded address, and when it
		// changed, take back what it now covers before anything else runs.
		excl, exclChanged := exclWatch.Get()
		if excl.Len() > 0 {
			clsCfg.UserExcluded, clsCfg.UserExcludedOverlap, clsCfg.UserExcludedName = excl.Contains, excl.Overlaps, excl.HasSite
		} else {
			clsCfg.UserExcluded, clsCfg.UserExcludedOverlap, clsCfg.UserExcludedName = nil, nil, nil
		}
		if exclChanged && (excl.Len() > 0 || prevExcluded > 0) {
			applyExclusionChange(ctx, clsCfg, state, excl, now, logf)
		}
		if exclChanged {
			prevExcluded = excl.Len()
		}
		sites.tick(ctx, clsCfg, state, lanIface, now, logf)

		flows, err := classifier.ScanWebConntrack("")
		if err != nil {
			logf("adaptive-route: conntrack scan failed: %v", err)
			continue
		}

		var actions []classifier.Action
		actions = append(actions, classifier.ClrFast(clsCfg, state, flows, now)...)
		actions = append(actions, classifier.ClrSoft(clsCfg, state, flows, now)...)
		actions = append(actions, classifier.ClrJudge(clsCfg, state, flows, now)...)
		actions = append(actions, classifier.ClrBlockPromote(clsCfg, state, now)...)
		recordLapsed(state, state.Expire(now), now, logf)

		applyAdaptiveRouteActions(ctx, actions, logf)
		for _, a := range classifier.ClrCheck(clsCfg, state, flows, now) {
			checks.start(ctx, a)
		}
		_, _ = adaptiveroute.SnapshotIfDirty(snapshotPath, now, adaptiveSnapshotInterval)
	}
}

// loadAdaptiveState returns the classifier state to start from: the saved one,
// or an empty one when there is none, when it is unreadable, or when somebody
// asked for a clean start.
//
// That request is markerPath: adaptiveRouteFlush (this package's own, or
// internal/botcontrol's -- both write the same marker, see either one's doc
// comment) can't just delete statePath before triggering the restart that leads
// here, because the *previous* process's shutdown save (adaptiveRouteClassifyLoop's
// ctx.Done() case) can silently recreate that file from its still-stale
// in-memory state after the delete already ran. Checking here instead is
// race-free: by the time this startup code runs, Entware's own stop-then-start
// restart sequence guarantees the previous process (and any final save it was
// going to do) has already finished. Both the marker (honored) and statePath (it
// may be the just-recreated stale copy) are removed rather than left for a
// future restart to trip over.
//
// A state judged by an older version is thrown away once, together with the
// redirect set it describes (flushSet): "confirmed" did not mean much then, and
// left alone the wrong ones would keep being refreshed for up to a day. Whatever
// is really blocked is found again on its next use.
func loadAdaptiveState(statePath, markerPath string, flushSet func() error, logf func(string, ...any)) *classifier.State {
	if _, err := os.Stat(markerPath); err == nil {
		_ = os.Remove(markerPath)
		_ = os.Remove(statePath)
		logf("adaptive-route: classifier state reset (requested via flush)")
		return classifier.NewState()
	}
	state, err := classifier.LoadState(statePath)
	switch {
	case err == nil:
		return state
	case errors.Is(err, classifier.ErrOldState):
		// Without the set emptied the old entries stay redirected, unknown to
		// the classifier, until the kernel times each of them out.
		if ferr := flushSet(); ferr != nil {
			logf("adaptive-route: emptying the redirect set judged by an older version: %v", ferr)
		} else {
			logf("adaptive-route: starting with an empty list: the saved one was judged by an older version")
		}
	}
	return classifier.NewState()
}

// probeEgress finds out whether the tunnel works right now: the failover
// daemon's last result while it is fresh and has not been gone by already, a
// probe of our own otherwise. That one may take ten seconds, see liveEgress
// for who waits for it. The answer comes with the time it was found out at,
// which for the failover daemon's is up to sharedProbeMaxAge ago.
func probeEgress(ctx context.Context, cfg *config.Config) egressAnswer {
	if at, err, ok := xrayctl.TakeLiveProbe(sharedProbeMaxAge); ok {
		return egressAnswer{err: err, at: at}
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := xrayctl.Probe(pctx, xrayctl.ProbeOptions{
		SOCKSAddr:    fmt.Sprintf("127.0.0.1:%d", cfg.Failover.SOCKSPort),
		URL:          cfg.Failover.HealthCheckURL,
		FallbackURLs: cfg.Failover.HealthCheckFallbackURLs,
		Retries:      cfg.Failover.CheckRetries,
		RetryDelay:   time.Duration(cfg.Failover.CheckRetryDelaySeconds) * time.Second,
		Timeout:      8 * time.Second,
	})
	return egressAnswer{err: err, at: time.Now()}
}

// adaptiveRouteHealthCheck is adaptive routing's own fail-open check --
// see healthCheckInterval/healthFailThreshold's doc comment for why this
// exists at all. Probes the live egress through the same local SOCKS
// inbound and the same HealthCheckURL/FallbackURLs/Retries/RetryDelay
// config the failover daemon's own health check already uses (see
// internal/failover's realActions.probeOptions) -- deliberately its own
// independent probe rather than reading failover.Daemon's state,
// because adaptiveRouteClassifyLoop has no reference to the live Daemon
// (it's constructed and run standalone from cmd/keenetic-xray's main).
// With a backup profile the failover daemon probes the same egress more often
// than this does; its result is used then (xrayctl.RecentLiveProbe) instead of
// opening another connection for the same answer.
//
// failedFails and failedOpen are the caller's own loop-scoped state,
// passed by pointer so this stays a plain function instead of a method
// on some new receiver type just for two counters.
func adaptiveRouteHealthCheck(ctx context.Context, healthFails *int, failedOpen *bool, logf func(string, ...any)) {
	cfg, err := config.Load(configPath())
	if err != nil || !cfg.AdaptiveRoute.Enabled || !keenetic.Available() {
		return
	}

	perr := liveEgress(ctx, cfg)

	if perr != nil {
		*healthFails++
		if *healthFails < healthFailThreshold || *failedOpen {
			return
		}
		*failedOpen = true
		adaptiveRouteFailedOpen.Store(true) // AR-09: tell reconcileAdaptiveRoute not to undo this
		// 30s, not adaptiveRouteOpTimeout -- same budget as the recovery
		// sequence below and applyAdaptiveRouteAtStartup/
		// reconcileAdaptiveRoute's own equivalent calls, all of which run
		// on this same classify-loop goroutine and must not be able to
		// block it indefinitely (see adaptiveRouteOpTimeout's doc comment
		// for the incident that found this gap).
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := adaptiveroute.ClearRedirect(cctx); err != nil {
			logf("adaptive-route: fail-open to DIRECT: clearing REDIRECT failed: %v", err)
			return
		}
		logf("adaptive-route: live egress unhealthy (%d probe failures) -- failed open to DIRECT", *healthFails)
		return
	}

	*healthFails = 0
	if !*failedOpen {
		return
	}
	*failedOpen = false
	adaptiveRouteFailedOpen.Store(false) // AR-09: reconcileAdaptiveRoute may re-assert again now

	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	iface, _, err := adaptiveRouteLAN(cctx, cfg)
	if err != nil {
		logf("adaptive-route: egress healthy again, but re-asserting REDIRECT failed: %v", err)
		return
	}
	if err := adaptiveroute.EnsureIPSet(cctx, adaptiveRouteIPSet); err != nil {
		logf("adaptive-route: egress healthy again, but ipset recreate failed: %v", err)
		return
	}
	if err := adaptiveroute.EnsureRedirect(cctx, adaptiveroute.RedirectOptions{
		SetName:       adaptiveRouteIPSet,
		Port:          cfg.AdaptiveRoute.EffectivePort(),
		LANInterfaces: []string{iface},
	}); err != nil {
		logf("adaptive-route: egress healthy again, but REDIRECT re-assert failed: %v", err)
		return
	}
	logf("adaptive-route: live egress healthy again -- re-enabled REDIRECT on %s", iface)
}

// applyAdaptiveRouteActions carries out one classification pass's
// Actions. Best-effort throughout, same spirit as
// keenetic.FlushConntrackForGroups' per-IP deletes: a single failed
// ipset/conntrack call isn't worth aborting the rest of the batch over,
// and every one of these is naturally retried on the next tick anyway.
// Logs AddIP/RemoveIP (the two user-meaningful events -- a destination
// started or stopped being redirected) so `keenetic-xray logs`/📜 Логи
// has something real to grep during hardware verification; the matching
// conntrack -D is just plumbing underneath an Add/Remove, not its own
// event. noteAdaptiveAction builds the line and keeps the counters and the
// per-address notes the bot's status and list read.
//
// An AddIP that fails is logged as such and not counted: the address never
// entered the redirect set, so calling it "redirecting" would put a false
// line in the very log the operator reads to find out what is redirected.
func applyAdaptiveRouteActions(ctx context.Context, actions []classifier.Action, logf func(string, ...any)) {
	now := time.Now()
	note := func(a classifier.Action) {
		if line := noteAdaptiveAction(a, now); line != "" {
			logf("%s", line)
		}
	}
	for _, a := range actions {
		actx, cancel := context.WithTimeout(ctx, adaptiveRouteOpTimeout)
		switch a.Kind {
		case classifier.ActionAddIP:
			if err := adaptiveroute.AddIP(actx, adaptiveRouteIPSet, a.IP, a.TTL); err != nil {
				logf("adaptive-route: adding %s to the redirect set failed: %v", a.IP, err)
				break
			}
			note(a)
		case classifier.ActionRemoveIP:
			_ = adaptiveroute.RemoveIP(actx, adaptiveRouteIPSet, a.IP)
			note(a)
		case classifier.ActionRemember, classifier.ActionForget:
			note(a)
		case classifier.ActionDeleteConntrack:
			keenetic.DeleteConntrackFlow(actx, a.Flow.Proto, a.Flow.Src, a.Flow.Dst, a.Flow.SPort, a.Flow.DPort)
		case classifier.ActionDeleteConntrackDst:
			keenetic.DeleteConntrackToward(actx, a.IP)
		}
		cancel()
	}
}

// reconcileAdaptiveRoute re-asserts the dataplane (ipset + REDIRECT rule)
// when the firmware has dropped it -- the classification loop's own
// ticker keeps running regardless, but it has nothing to redirect into
// without this. Same cheap-check-then-fix shape as the other reconcile
// steps in this file's neighbors (reconcileMSSClamp, reconcileWGTransport).
func reconcileAdaptiveRoute(ctx context.Context, cfg *config.Config, logf func(string, ...any)) {
	// AR-09: a missing REDIRECT rule isn't always the firmware having
	// dropped it -- adaptiveRouteHealthCheck clears it on purpose when
	// the live egress is confirmed dead, and re-asserting it here would
	// silently send traffic straight back into a tunnel that's still
	// down. Wait for the health check's own recovery probe to confirm
	// egress is healthy and clear this flag instead. Checked first, ahead
	// of Enabled/Available() below, since it's the cheapest possible
	// guard (an atomic load, no syscall) and the outcome (skip entirely)
	// is the same regardless of check order.
	if adaptiveRouteFailedOpen.Load() {
		return
	}
	if !cfg.AdaptiveRoute.Enabled || !keenetic.Available() {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	iface, _, err := adaptiveRouteLAN(cctx, cfg)
	if err != nil {
		logf("adaptive-route: reconcile LAN detection failed: %v", err)
		return
	}
	opts := adaptiveroute.RedirectOptions{
		SetName:       adaptiveRouteIPSet,
		Port:          cfg.AdaptiveRoute.EffectivePort(),
		LANInterfaces: []string{iface},
	}
	if adaptiveroute.RedirectInPlace(cctx, opts) {
		return
	}
	if err := adaptiveroute.EnsureIPSet(cctx, adaptiveRouteIPSet); err != nil {
		logf("adaptive-route: ipset create failed: %v", err)
		return
	}
	if err := adaptiveroute.EnsureRedirect(cctx, opts); err != nil {
		logf("adaptive-route: reconcile failed: %v", err)
		return
	}
	logf("adaptive-route: re-asserted REDIRECT on %s :%d (firmware had dropped it)", iface, opts.Port)
}
