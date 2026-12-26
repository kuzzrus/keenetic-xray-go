package main

import (
	"os"
	"path/filepath"
)

const defaultConfigPath = "/opt/etc/keenetic-xray/config.json"

func configPath() string {
	return envOr("KEENETIC_XRAY_CONFIG", defaultConfigPath)
}

const defaultXrayBinary = "/opt/sbin/xray"

func xrayBinaryPath() string {
	return envOr("KEENETIC_XRAY_BINARY", defaultXrayBinary)
}

const defaultNaiveBinary = "/opt/sbin/naive"

// naiveBinaryPath is where the naive sidecar (internal/naivecore) lives --
// fetched lazily, only once a Protocol=="naive" profile exists (or via
// `internal ensure-naive-core`), not by every install.
func naiveBinaryPath() string {
	return envOr("KEENETIC_XRAY_NAIVE_BINARY", defaultNaiveBinary)
}

const defaultProductionConfigPath = "/opt/var/lib/keenetic-xray/xray-production.json"

func productionConfigPath() string {
	return envOr("KEENETIC_XRAY_PRODUCTION_CONFIG", defaultProductionConfigPath)
}

const defaultPretestConfigPath = "/opt/var/lib/keenetic-xray/xray-pretest.json"

func pretestConfigPath() string {
	return envOr("KEENETIC_XRAY_PRETEST_CONFIG", defaultPretestConfigPath)
}

// qualitySweepConfigPath is the scratch xray config the all-profiles
// quality sweep rewrites once per probed profile.
func qualitySweepConfigPath() string {
	return envOr("KEENETIC_XRAY_SWEEP_CONFIG", "/opt/var/lib/keenetic-xray/xray-sweep.json")
}

// qualityStatePath is where the quality sweep persists its last run, read
// by `keenetic-xray status` and the bot heartbeat.
func qualityStatePath() string {
	return envOr("KEENETIC_XRAY_QUALITY_STATE", logDir()+"/quality.json")
}

// selfUpdateMarkerPath is where a self-update drops its rollback marker
// (selfupdate.Marker): the version it left + the .ipk URL to get back.
// Read by the post-update watcher and `internal self-rollback`.
func selfUpdateMarkerPath() string {
	return envOr("KEENETIC_XRAY_SELFUPDATE_MARKER", logDir()+"/self-update.json")
}

// programPath is where the package puts this program.
func programPath() string {
	return envOr("KEENETIC_XRAY_PROGRAM", "/opt/sbin/keenetic-xray")
}

// rollbackLogPath is where a rollback's opkg run writes its output --
// a file of its own, never a pipe into the process that started it (N2;
// see internal/selfupdate's opkgInstallToFile).
func rollbackLogPath() string {
	return envOr("KEENETIC_XRAY_ROLLBACK_LOG", logDir()+"/rollback.log")
}

// autoRollbackNoticePath is where cmdWatchdogRestartHook leaves a small
// note after a successful auto-rollback, for watchAutoRollbackNotice (a
// goroutine on the next successful boot, mirroring watchPostUpdate) to
// turn into a chat event. Needed because the rollback itself runs as a
// one-shot CLI invocation from the watchdog's own cron script -- it has
// no Events channel of its own to push a notification through directly.
func autoRollbackNoticePath() string {
	return envOr("KEENETIC_XRAY_AUTOROLLBACK_NOTICE", logDir()+"/auto-rollback-notice.json")
}

// adaptiveRouteStatePath is where Susanin Phase 2's classifier persists
// its test/ok/cooldown state (internal/classifier.SaveState/LoadState)
// across restarts.
func adaptiveRouteStatePath() string {
	return envOr("KEENETIC_XRAY_ADAPTIVE_ROUTE_STATE", logDir()+"/adaptive-route-state.json")
}

// adaptiveRouteResetMarkerPath flags that adaptiveRouteClassifyLoop's
// next startup should discard whatever adaptiveRouteStatePath currently
// holds, even if a file is sitting there -- written by both this
// package's own adaptiveRouteFlush and internal/botcontrol's (AR-10:
// the two used to differ here, this package's own version doing a
// direct os.Remove instead); see either one's doc comment for why a
// plain os.Remove of the state file alone, done while the daemon
// carrying the state to be cleared is still running, isn't reliable on
// its own.
func adaptiveRouteResetMarkerPath() string {
	return adaptiveRouteStatePath() + ".reset"
}

// adaptiveRouteSnapshotPath is where the daemon publishes its adaptive-routing
// counters and per-address notes (internal/adaptiveroute.WriteSnapshot) for
// the CLI -- `transport adaptive list` runs in another process and cannot see
// the daemon's memory. Under /tmp on purpose: a RAM disk on the router, since
// the file is rewritten every few seconds while things are happening and must
// never cost flash writes. Losing it on a reboot loses nothing the daemon
// does not rebuild.
func adaptiveRouteSnapshotPath() string {
	return envOr("KEENETIC_XRAY_ADAPTIVE_SNAPSHOT", "/tmp/keenetic-xray-adaptive.json")
}

// knownRangesCachePath is where knownRangesRefreshLoop keeps its daily-
// refreshed copy of internal/knownranges' source list (lord-alfred/
// ipranges), so ClrBlockPromote's KnownRangeLookup has something to
// consult from the first classify tick after a restart, before the
// first background refresh of a given run has had a chance to complete.
func knownRangesCachePath() string {
	return envOr("KEENETIC_XRAY_KNOWN_RANGES_CACHE", logDir()+"/known-ranges.txt")
}

// georangesCachePath is where georangesRefreshLoop keeps its daily-
// refreshed copy of internal/georanges' source list (HackingGate/
// Country-IP-Blocks' RU_IPv4.txt), so internal/classifier's
// ExcludedRangeLookup has something to consult from the first classify
// tick after a restart, before the first background refresh of a given
// run has had a chance to complete. Same reasoning as
// knownRangesCachePath, a separate file since it's an independently
// refreshed dataset.
func georangesCachePath() string {
	return envOr("KEENETIC_XRAY_GEORANGES_CACHE", logDir()+"/georanges-ru.txt")
}

const defaultOptPath = "/opt"

func optPath() string {
	return envOr("KEENETIC_XRAY_OPT", defaultOptPath)
}

const defaultLogDir = "/opt/var/log/keenetic-xray"

// daemonLogPath is the daemon's own rolling activity log (applog): its
// startup/reconcile lines plus supervised xray-core stderr. Read by
// `keenetic-xray logs` and the bot's daemon_log action.
func daemonLogPath() string {
	return envOr("KEENETIC_XRAY_DAEMON_LOG", logDir()+"/daemon.log")
}

func logDir() string {
	return envOr("KEENETIC_XRAY_LOG_DIR", defaultLogDir)
}

// selfUpdateLogPath is where selfUpdate's detached install.sh run writes
// its stdout/stderr -- a real file, not the in-process bytes.Buffer pipe
// this replaced (see the change's own commit message for why that pipe
// was the actual cause of "the update button kills everything": prerm
// stops the agent mid-update, which closes the pipe's read end held by a
// goroutine in that exact process, SIGPIPE-killing whichever part of the
// install chain writes next). A real file's fd stays valid regardless of
// whether this process is still alive to read it.
func selfUpdateLogPath() string {
	return envOr("KEENETIC_XRAY_SELFUPDATE_LOG", logDir()+"/self-update.log")
}

// selfUpdateLockPath's mtime marks a self-update as in progress -- see
// selfUpdate's own doc comment. Freshness (not existence) is what
// matters: a lock left over from a run that never got to clean up after
// itself (the detached chain crashing outright, a full power loss) ages
// out on its own after selfUpdateOverallTimeout instead of wedging every
// future update attempt.
func selfUpdateLockPath() string {
	return envOr("KEENETIC_XRAY_SELFUPDATE_LOCK", logDir()+"/self-update.lock")
}

// watchdogLogPath is where the watchdog cron entry appends a line each
// time it actually restarts the daemon (not on every routine check) --
// see install.SetWatchdogCron. Under logDir so `menu`'s existing log
// tail already picks it up alongside anything else logged there.
func watchdogLogPath() string {
	return envOr("KEENETIC_XRAY_WATCHDOG_LOG", logDir()+"/watchdog.log")
}

// watchdogScriptPath is the small shell script the watchdog cron entry
// runs. It's a file rather than an inline crontab command because
// busybox crond echoes the whole command of every job to syslog on each
// tick -- an inline snippet would litter the router log every couple of
// minutes (see install.SetWatchdogCron). Kept next to config.json so a
// package purge (install.PrermCleanup) removes it along with everything
// else under the config dir.
func watchdogScriptPath() string {
	return envOr("KEENETIC_XRAY_WATCHDOG_SCRIPT", filepath.Dir(configPath())+"/watchdog.sh")
}

const defaultRunDir = "/opt/var/run"

func runDir() string {
	return envOr("KEENETIC_XRAY_RUN_DIR", defaultRunDir)
}

// netfilterHookPath is the ndm firewall-rebuild hook this project ships
// (packaging/ndm/netfilter.d/50-keenetic-xray.sh) -- it SIGUSR1's the
// daemon so a reconcile runs the instant ndm touches the firewall.
func netfilterHookPath() string {
	return envOr("KEENETIC_XRAY_NETFILTER_HOOK", "/opt/etc/ndm/netfilter.d/50-keenetic-xray.sh")
}

// ndmHookPaths is every ndm hook script the package installs -- the
// firewall-rebuild one plus the ifipchanged / ifstatechanged siblings
// (see packaging/ndm/*). opkg deletes them with the package; prerm
// cleanup drops them too in case a botched removal leaves a copy behind
// SIGUSR1'ing a dead PID. The KEENETIC_XRAY_NETFILTER_HOOK override
// still names the firewall hook so existing tests keep working; the
// other two derive from the same directory root.
func ndmHookPaths() []string {
	nf := netfilterHookPath()
	ndmRoot := filepath.Dir(filepath.Dir(nf)) // .../ndm/netfilter.d -> .../ndm
	base := filepath.Base(nf)                 // 50-keenetic-xray.sh
	return []string{
		nf,
		filepath.Join(ndmRoot, "ifipchanged.d", base),
		filepath.Join(ndmRoot, "ifstatechanged.d", base),
	}
}

// presetsOverlayDir is where internal/presets.Refresh keeps the daily
// repo-refreshed routing-list presets. Next to config.json so a package
// purge (install.PrermCleanup) clears it too; the embedded copy is the
// fallback when it's absent.
func presetsOverlayDir() string {
	return envOr("KEENETIC_XRAY_PRESETS_DIR", filepath.Dir(configPath())+"/presets")
}

const defaultAgentTokenFile = "/opt/etc/keenetic-xray/agent-token.secret"

func defaultAgentTokenPath() string {
	return envOr("KEENETIC_XRAY_AGENT_TOKEN_FILE", defaultAgentTokenFile)
}

// defaultCronFile is Entware's per-user crontab (dcron/vixie-cron
// convention -- confirmed against the reference project's own scheduled
// recovery entries, internal/install.SetWatchdogCron).
const defaultCronFile = "/opt/var/spool/cron/crontabs/root"

func cronFilePath() string {
	return envOr("KEENETIC_XRAY_CRON_FILE", defaultCronFile)
}

// pidFilePath is where `keenetic-xray daemon` records its own PID, so a
// CLI command run afterward (setup, subscription, proxy0, failover set)
// can find it and signal a live config reload -- see signalDaemonReload
// in daemonctl.go. Since 2026-09-27 it is also how the init script
// itself tells the daemon apart from every other process named
// keenetic-xray (packaging/init.d/S99keenetic-xray's daemon_pid), so its
// two-line format -- PID, then start-time token -- is a contract with
// that script: change one, change the other.
func pidFilePath() string {
	return envOr("KEENETIC_XRAY_PID_FILE", runDir()+"/keenetic-xray.pid")
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// l7sniStatsPath is where the daemon publishes what the L7 capture has
// counted (names seen, QUIC Initials decrypted, ECH extensions, ...), for
// `transport l7sni stats` and the bot. /tmp is RAM on a Keenetic, so the
// periodic rewrite costs no flash.
func l7sniStatsPath() string {
	return envOr("KEENETIC_XRAY_L7SNI_STATS", "/tmp/keenetic-xray-l7sni.json")
}

// subscriptionRefreshStatePath is where the daemon's periodic subscription
// refresh keeps its bookkeeping (subscription.RefreshState), read by
// `subscription auto` and the bot's status.
func subscriptionRefreshStatePath() string {
	return envOr("KEENETIC_XRAY_SUB_REFRESH_STATE", logDir()+"/subscription-refresh.json")
}
