// Command keenetic-xray is the single entry point for the installer, daemon,
// CLI, setup wizard, and control-server agent — dispatched by subcommand.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/applog"
	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
	"github.com/kuzzrus/keenetic-xray-go/internal/mcpadmin"
	"github.com/kuzzrus/keenetic-xray-go/internal/netfetch"
	"github.com/kuzzrus/keenetic-xray-go/internal/presets"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// silentExitCode lets a subcommand whose whole job is a yes/no answer for
// a calling shell script (tested the normal Unix way, `if command; then`)
// propagate a specific exit status through the same error-return plumbing
// every other subcommand uses, without main's generic "keenetic-xray:
// <message>" line printing what would otherwise look like a failure on
// what's actually the ordinary, expected outcome (see cmdNeedsSetup).
type silentExitCode int

func (e silentExitCode) Error() string { return "" }

func main() {
	err := run(os.Args[1:])
	var code silentExitCode
	if errors.As(err, &code) {
		os.Exit(int(code))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "keenetic-xray:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usageError("")
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version":
		fmt.Println(version.String())
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	case "setup":
		return cmdSetup(rest)
	case "menu":
		return cmdMenu(rest)
	case "daemon":
		return cmdDaemon(rest)
	case "profile":
		return cmdProfile(rest)
	case "subscription":
		return cmdSubscription(rest)
	case "status":
		return cmdStatus(rest)
	case "doctor":
		return cmdDoctor(rest)
	case "variant":
		return cmdVariant(rest)
	case "agent":
		return cmdAgent(rest)
	case "proxy0":
		return cmdProxy0(rest)
	case "failover":
		return cmdFailover(rest)
	case "watchdog":
		return cmdWatchdog(rest)
	case "logs":
		return cmdLogs(rest)
	case "routes":
		return cmdRoutes(rest)
	case "dns":
		return cmdDNS(rest)
	case "transport":
		return cmdTransport(rest)
	case "addon", "addons":
		return cmdAddon(rest)
	case "rci":
		return cmdRCI(rest)
	case "georanges":
		return cmdGeoranges(rest)
	case "explain":
		return cmdExplain(rest)
	case "diag":
		return cmdDiag(rest)
	case "internal":
		return cmdInternal(rest)
	case "mcp":
		return cmdMCP(rest)
	default:
		return usageError(cmd)
	}
}

func usageError(cmd string) error {
	printUsage()
	if cmd == "" {
		return fmt.Errorf("no command given")
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `usage: keenetic-xray <command> [args]

commands:
  version                                          print version and exit
  setup [--wizard]                                  first run: full wizard; later: show current config and edit one field (--wizard forces the wizard)
  menu                                              interactive control panel (manage the router over SSH, no bot)
  daemon                                            run the failover daemon in the foreground
  profile {add <vless-uri>|list|remove <index>}
  subscription {set-url <url>|refresh|list|set-primary <i>|set-backup <i>|auto [off|on|<hours>]}   auto = keep the subscription fresh by itself (default: every 12 h)
  status                                            show configured profiles and variant
  doctor                                            run diagnostic checks
  variant {show|set mini|set full}
  agent {configure <url> <router-id> <fingerprint> <token>|enable|disable|status}
  proxy0 {show|set [--lan-ip=192.168.x.1] [--health-check=on|off]|off}
                                                  point Keenetic's Proxy0 at the local inbound; the health check lets its routes fall back to the ISP while xray is down
  failover {show|set <key> <value>}              tune health-check thresholds (applies live)
  watchdog {show|enable|disable|log}              cron entry that restarts the daemon if it's not running
  logs [N] | logs access {on|off}                 last N lines of the daemon's rolling log (default 200); xray's per-connection log (off by default)
  routes {list|show [name]|new <name> [entries…]|add <name> <entries…>|del <name> <entries…>|rm <name>|enable|disable <name>|set <name> [--iface=] [--exclusive]|apply}
                                                  KeeneticOS 5.0+ DNS-based routing: send named lists of domains/subnets through Proxy0
  transport {show|mode auto|packet-up|stream-up|stream-one|mode-clear|mss <1200..1452|auto|off>|wg {show|on|off}}
                                                  xhttp mode override; forwarded-TCP MSS clamp on the Proxy0 path (PMTU fix); or an in-router WireGuard hop into xray
  addon {list|show <id>|status <id>|install <id>|remove <id>|configure <id> <k=v>…}
                                                  optional router-side components: unbound (local DNS), nfqws2 (DPI bypass), conntrack, cron
  rci {show|probe [url]|enable [url]|disable|token [<t>|clear]}  read the router config over the local RCI JSON API instead of ndmc (hedge for ndmc-sandboxed firmware); KeeneticOS 5.2+ needs an access token
  georanges {show|refresh [--force]}              Russian IPv4 list behind adaptive routing's exclusion: cache vs built-in copy; fetch the latest now
  explain <name|ip>                               does this site go through the tunnel, and why: router and config lists, adaptive set, exclusions, Russian ranges (changes nothing)
  mcp {status|test|token|revoke|on|off|restart|port|allow|https|lan|publish|unpublish|approve}
  diag                                           one-shot diagnostic bundle to stdout (config with secrets redacted + resolver/addon/rci/keenetic state + log tail)`)
}

func cmdDaemon(args []string) (err error) {
	// One by hand next to the service would start a second xray on the same
	// ports, and take the pidfile along when it ends: the watchdog then misses
	// the daemon and starts another, with one more xray, for good.
	if pid := otherDaemonPID(); pid != 0 {
		return fmt.Errorf("демон уже работает (pid %d). Его лог: keenetic-xray logs. Чтобы запустить на переднем плане, сначала останови службу: %s stop", pid, initScript)
	}
	dropInstallEnv()
	// The daemon keeps its own rolling log (and xray-core's stderr) so
	// `keenetic-xray logs` / the bot's 📜 Логи can show recent activity
	// without SSH. Best-effort: a directory it can't create just means
	// stdout only.
	//
	// Opened first, before anything that can fail (2026-09-27 external
	// review, BOOT-04): config.Load used to run before this log existed,
	// so a broken config.json stopped the daemon with nothing in
	// daemon.log -- and its stderr went to /dev/null under the old init
	// script, so nowhere at all.
	var dlog *applog.Writer
	if w, e := applog.New(daemonLogPath(), 0); e == nil {
		dlog = w
		defer dlog.Close()
	} else {
		fmt.Fprintln(os.Stderr, "warning: daemon log file unavailable:", e)
	}
	restoreStdio, stdioTeed := teeStdio(dlog)
	defer restoreStdio()
	fmt.Printf("%s daemon start: %s, pid %d\n", time.Now().Format("15:04:05"), version.String(), os.Getpid())
	// Deferred after teeStdio's own restore, so it runs first -- while
	// stdout still reaches daemon.log.
	defer func() {
		if err != nil {
			fmt.Printf("%s daemon exiting: %v\n", time.Now().Format("15:04:05"), err)
			sysLog("daemon exiting: " + err.Error())
		}
	}()

	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}

	paths := daemonPaths()
	paths.XrayStderr = applog.Tee(dlog)
	d := failover.NewDaemon(paths, cfg)
	d.SetProxyInUse(proxy0PointsHere)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mcpadmin.Supervise(ctx, configPath())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Println("shutting down...")
		cancel()
	}()

	// Best-effort: a CLI command (setup, subscription, proxy0, failover
	// set) that just saved a config change signals this pidfile's owner
	// with SIGHUP to apply it live (see ReloadConfig below) instead of
	// needing a full daemon restart. Not writing it just means those
	// commands fall back to the old "restart to apply" guidance.
	if cleanup, err := writeDaemonPIDFile(); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not write pidfile, live config reload from the CLI won't be available:", err)
	} else {
		defer cleanup()
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	// handler is assigned further below, inside the `if cfg.Agent.Enabled`
	// block -- the goroutine that consumes hup is only started after that
	// block closes (CFG-01: closing over handler from here would be an
	// unsynchronized read of a variable another goroutine is still
	// initializing, the same bug class this reload path exists to avoid).
	// signal.Notify is registered here regardless, so an early SIGHUP
	// isn't lost -- the channel is buffered.
	var handler *botcontrol.RouterHandler

	if p, b := cfg.Primary(), cfg.Backup(); p != nil && b != nil {
		fmt.Printf("starting failover daemon (primary=%s, backup=%s)\n", p.Remark, b.Remark)
	}

	var logw io.Writer = os.Stdout // teeStdio already copies it into daemon.log
	if !stdioTeed {
		logw = io.MultiWriter(os.Stdout, applog.Tee(dlog))
	}
	logf := func(format string, a ...any) {
		fmt.Fprintf(logw, time.Now().Format("15:04:05")+" "+format+"\n", a...)
	}
	presets.SetOverlay(presetsOverlayDir())
	netfetch.Logf = logf // which way a download got through, in daemon.log with the rest
	go func() {          // unpacking a packed core to ask its version takes seconds on a slow router
		if v, old := xraycore.TooOld(xrayBinaryPath()); old {
			logf("%s", coreTooOldMessage(v))
		}
	}()
	// Before anything that reads it (the reconcile steps below, the bot).
	tunGate = newTunGate(d, logf)
	if cfg.RCI.Enabled {
		if url, err := keenetic.UseRCI(cfg.RCI.BaseURL(), cfg.RCI.Token); err != nil {
			logf("rci: %v — читаю конфиг через ndmc", err)
		} else {
			logf("rci: конфиг роутера читаю через %s (записи — ndmc)", url)
		}
	}
	// Each of these reconciles a different, independent Keenetic facility
	// (Proxy0 interface binding, route object-groups, the WG-transport
	// interface, MSS-clamp iptables rules, DNS-proxy config, adaptive-
	// route ipset/conntrack) against cfg -- no ordering dependency between
	// them, no shared mutable state (internal/keenetic's RCI client is
	// already mutex-guarded for exactly this kind of concurrent use). Run
	// concurrently instead of sequentially: each is already individually
	// timeout-bounded (30-90s), but run one after another the *sum* of
	// those bounds had grown, release by release, into the real cause of
	// a regression reported live (2026-09-17) -- self-update used to feel
	// instant and started taking minutes as more of these accumulated,
	// with the daemon's Telegram polling and failover state machine (both
	// started only after this whole chain, further below) unreachable
	// for the entire wait. Concurrent, the wall-clock cost collapses from
	// the sum of all six to roughly the slowest one.
	//
	// And xray no longer waits for any of it (2026-09-27 external review,
	// BOOT-03): the failover daemon -- the production instance -- starts
	// right after the WG-transport step and alongside the rest. That one
	// step has to go first: it may re-key the Keenetic side and save the
	// new key into cfg, which the production config is generated from.
	// The other five only touch Keenetic's own settings and only read
	// cfg, so they run fine next to a production instance that is
	// already up -- and until they finish, Proxy0's health check keeps
	// clients on the ISP rather than on a dead proxy.
	startupBegin := time.Now()
	applyWGTransportAtStartup(cfg, logf)
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	var startupWG sync.WaitGroup
	for _, fn := range []func(){
		func() { applyProxy0AtStartup(ctx, cfg, logf) },
		func() { applyRoutesAtStartup(cfg, logf) },
		func() { applyMSSClamp(cfg, logf) },
		func() { applyDNSAtStartup(cfg, logf) },
		func() { applyAdaptiveRouteAtStartup(cfg, logf) },
		// Not before xray: nothing here changes what the production
		// config is generated from (no key to re-read, unlike WG), and
		// once the OpkgTun device exists the first config already
		// carries the tun inbound. If it was missing, this is what
		// creates it and then gets the inbound into the running xray.
		func() { reconcileTunTransport(ctx, d, cfg, logf) },
	} {
		startupWG.Add(1)
		go func(f func()) {
			defer startupWG.Done()
			f()
		}(fn)
	}
	startupWG.Wait()
	logf("startup: reconciled wg-transport, then proxy0/routes/mss/dns/adaptive-route/tun-transport alongside xray, in %s", time.Since(startupBegin).Round(time.Millisecond))
	// Synchronous, bounded, and deliberately AFTER the group above rather
	// than folded into it: see georangesBootstrap's own doc comment for
	// why ClrFast/ClrSoft's ExcludedRangeLookup veto must never race its
	// own data source the way it used to -- it still needs to finish
	// before adaptiveRouteClassifyLoop starts, just below.
	georangesFetched := georangesBootstrap(ctx, logf)
	go adaptiveRouteClassifyLoop(ctx, logf)
	go l7SNIClassifyLoop(ctx, logf)
	// Only built when the agent can actually deliver it -- presetRefreshLoop
	// runs regardless (it also keeps the local overlay fresh for CLI-only
	// use), so a nil channel here just means it skips the notify step.
	var presetDrift, subRefreshEvents chan botcontrol.Event
	if cfg.Agent.Enabled {
		presetDrift = make(chan botcontrol.Event, 1)
		subRefreshEvents = make(chan botcontrol.Event, 2)
	}
	go routerReconcileLoop(ctx, d, logf)
	go tunGate.Run(ctx)
	go presetRefreshLoop(ctx, logf, presetDrift)
	// Like the preset loop it runs with or without the bot; a nil channel just
	// means it has nobody to tell.
	go subscriptionAutoRefreshLoop(ctx, logf, subRefreshEvents)
	go knownRangesRefreshLoop(ctx, logf)
	go georangesRefreshLoop(ctx, logf, georangesFetched)
	startQualitySweep(ctx, cfg, logf)
	watchReconcileSignal(ctx, func() { reconcileOnce(ctx, d, logf) }) // SIGUSR1 from the netfilter.d hook

	if cfg.Agent.Enabled {
		h, err := startAgent(ctx, cfg, d, logf, presetDrift, subRefreshEvents)
		if err != nil {
			// Used to be `return err` (2026-09-27 external review,
			// BOOT-03): the whole daemon, proxy included, down over a
			// bot setting. The bot is a convenience; the proxy is the job.
			logf("agent: %v -- running without the bot, the proxy is unaffected; fix the agent settings and restart the daemon", err)
			sysLog("agent not started: " + err.Error())
			go drainEvents(ctx, presetDrift) // nobody else will read it now
			go drainEvents(ctx, subRefreshEvents)
		} else {
			handler = h
		}
	}

	go func() {
		for range hup {
			fresh, err := config.Load(configPath())
			if err != nil {
				fmt.Fprintln(os.Stderr, "reload: loading config:", err)
				continue
			}
			// Pick up an rci enable/disable done via the CLI without a restart.
			if fresh.RCI.Enabled {
				if _, e := keenetic.UseRCI(fresh.RCI.BaseURL(), fresh.RCI.Token); e != nil {
					fmt.Fprintln(os.Stderr, "reload: rci:", e)
				}
			} else {
				_, _ = keenetic.UseRCI("", "")
			}
			if d.ReloadConfig(ctx, fresh) {
				fmt.Println("reload: applied")
			} else {
				fmt.Fprintln(os.Stderr, "reload: daemon not ready yet")
			}
			// CFG-01: hand the bot handler its own independent copy of
			// this same reload -- deliberately a second config.Load, not
			// fresh itself (ReloadConfig's *d.cfg = *fresh is a shallow
			// copy; reusing fresh here would leave d.cfg and the bot's
			// adopted copy sharing sub-object memory, e.g. the same
			// Profiles backing array). Unconditional regardless of
			// whether ReloadConfig above found the daemon ready: the
			// bot's own view should track disk state on its own
			// schedule, not the daemon's.
			if handler != nil {
				if botFresh, err := config.Load(configPath()); err == nil {
					handler.ConfigReload.Store(botFresh)
				} else {
					fmt.Fprintln(os.Stderr, "reload: loading config for agent:", err)
				}
			}
		}
	}()

	// Run was started right after the WG-transport step, see above.
	runResult := <-runErr
	stopping := ctx.Err() != nil
	cancel()
	if cleanupErr := clearStoppedRedirect(); cleanupErr != nil {
		logf("adaptive-route: %v", cleanupErr)
	}
	if !stopping {
		return runResult
	}
	return nil
}

// startAgent wires up and launches the bot-control agent, returning its
// command handler. Both config reads happen before anything is started,
// so an error leaves nothing half-running; cmdDaemon then carries on
// without the agent.
func startAgent(ctx context.Context, cfg *config.Config, d *failover.Daemon, logf func(string, ...any), presetDrift, subRefreshEvents chan botcontrol.Event) (*botcontrol.RouterHandler, error) {
	opts, err := loadAgentOptions(cfg)
	if err != nil {
		return nil, fmt.Errorf("enabled but misconfigured: %w", err)
	}
	// CFG-01: RouterHandler gets its own independently-loaded config,
	// never the same *config.Config pointer as the daemon's cfg -- see
	// RouterHandler.Config's own doc comment for why sharing it was a real
	// data race (this handler's command dispatch runs on its own
	// goroutine, unsynchronized with the daemon's Run goroutine).
	botCfg, err := config.Load(configPath())
	if err != nil {
		return nil, fmt.Errorf("enabled but config could not be loaded a second time: %w", err)
	}

	postUpd := make(chan botcontrol.Event, 1)
	go watchPostUpdate(ctx, d.State, postUpdateProbe(cfg), selfUpdateMarkerPath(), postUpd, logf)
	autoRollback := make(chan botcontrol.Event, 1)
	go watchAutoRollbackNotice(ctx, autoRollback)
	selfUpdateFail := make(chan botcontrol.Event, 1)
	opts.Events = botcontrol.Merge(ctx,
		botcontrol.WatchStuckPrimary(ctx, d.Snapshot,
			cfg.Failover.PrimaryStuckWarnAfter(),
			botcontrol.FailoverEvents(ctx, d.Events())),
		postUpd,
		autoRollback,
		presetDrift,
		subRefreshEvents,
		selfUpdateFail,
	)
	handler := &botcontrol.RouterHandler{
		Daemon: d, Config: botCfg, ConfigPath: configPath(),
		AgentToken: opts.Token,
		XrayBinary: xrayBinaryPath(), OptPath: optPath(),
		InitScript:             initScript,
		CronFile:               cronFilePath(),
		WatchdogScript:         watchdogScriptPath(),
		WatchdogLog:            watchdogLogPath(),
		DaemonLog:              daemonLogPath(),
		Logf:                   logf,
		QualityStatePath:       qualityStatePath(),
		SubRefreshStatePath:    subscriptionRefreshStatePath(),
		LatestRelease:          latestRelease,
		SelfUpdateMarker:       selfUpdateMarkerPath(),
		SelfUpdateLog:          selfUpdateLogPath(),
		SelfUpdateLock:         selfUpdateLockPath(),
		SelfUpdateEvents:       selfUpdateFail,
		AdaptiveRouteStatePath: adaptiveRouteStatePath(),
		TunGate:                tunGate,
		ReconcileL7SNI:         func(ctx context.Context) error { return reconcileL7SNIFromDisk(ctx, logf) },
		ReconcileAdaptive: func(ctx context.Context) {
			if cfg, err := config.Load(configPath()); err == nil {
				reconcileAdaptiveRoute(ctx, cfg, logf)
			}
		},
		L7SNIStatsText: func() (string, error) { return l7sniStatsText(time.Now()) },
		L7SNINames:     l7sniNamesFromDisk,
		Explain:        explainNow,
	}
	opts.StatusFunc = func(ctx context.Context) string {
		out, _ := handler.Handle(ctx, botcontrol.Command{Action: botcontrol.ActionStatus})
		return out
	}
	go func() {
		if err := botcontrol.Run(ctx, opts, handler); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "agent stopped:", err)
		}
	}()
	fmt.Println("bot-control agent enabled, polling", opts.ControlServerURL)
	return handler, nil
}
