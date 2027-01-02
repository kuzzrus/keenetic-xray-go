# Architecture

## One binary, dispatched by subcommand

`cmd/keenetic-xray` is the only binary this project ships *for the
router*. There is no separate CLI/daemon/agent binary split on that side:
a stdlib-only Go binary is roughly the same size (~6.6MB arm64 / ~7.9MB
mipsle, stripped -- `-s -w -trimpath`, `CGO_ENABLED=0`, zero external
deps) regardless of which features are compiled in, since Go statically
links its runtime either way -- splitting into multiple binaries would
buy little and would reintroduce, at the binary level, the "many
near-duplicate artifacts" problem this project deliberately avoids at
the installer level (see below). The `.ipk` ships this binary
**UPX-packed** (`release.yml`: ~2.5MB arm64 LZMA / ~4MB mipsle NRV, and
qemu-smoke-tested there) -- same treatment as the vendored xray-core;
the standalone `keenetic-xray-linux-<arch>` release assets stay unpacked
as a recovery fallback. `cmd/keenetic-xray-control-server` is
a genuinely separate binary, but deliberately so -- see
`docs/bot-control-design.md` for why the VPS side isn't part of this
split.

Current subcommands: `version`, `setup`, `daemon`, `profile`,
`subscription`, `status`, `doctor`, `variant`, `agent` (configure/enable/
disable/status for the control-server polling loop -- Full variant only,
see `docs/bot-control-design.md`), `proxy0`, `failover`, `watchdog`
(show/enable/disable/log the cron entry that restarts the daemon if it's
not running -- rc.func doesn't do this on its own, unlike the
control-server's systemd unit's `Restart=on-failure`; `enable` calls
`internal/install.EnsureCron` first, installing Entware's `cron` package
via opkg if it's missing. The crontab line just runs a small script at
`watchdogScriptPath()` -- kept out of the line itself because busybox
crond echoes a job's whole command to syslog every tick -- which logs a
line to `watchdogLogPath()` only when it actually restarts the daemon,
not on every routine tick -- also reachable from the bot, see
`docs/bot-control-design.md`), and the hidden
`internal postinst-setup` / `internal prerm-cleanup` used only by the
`.ipk`'s packaging scripts.

## Package layout

| Package | Responsibility |
|---|---|
| `internal/config` | `Config`/`Profile` types, `config.json` load/save/validate, `vless://` URI parsing and formatting (including the `extra=` xhttp tuning blob, kept as raw JSON and merged into `xhttpSettings` so xmux/`sc*` reach xray), Xray-core JSON config generation |
| `internal/subscription` | Fetching, base64-decoding, and parsing V2Ray-style subscription URLs; remark-based re-matching of the previously-selected primary/backup across a refresh; `ResolveSource`/`Pick` turn one slot's own source (raw link or sub URL + selector) into a single profile, shared by the bot's 🔗 Источники flow and by `sub_refresh` re-fetching independently-sourced slots |
| `internal/xrayctl` | `Supervisor` (start/stop/restart an xray-core process, crash-restart with backoff), `StopLeftovers` (ends the xray/naive that a daemon which died without cleaning up -- kill -9, OOM, a crash -- left running, before a new one is started: both listen with `SO_REUSEPORT`, so two of them would silently share the connections; recognised by `/proc/<pid>/exe` plus the exact config path, never by name alone) and `Probe` (health check through the live SOCKS5 proxy, including a minimal hand-rolled SOCKS5 CONNECT client -- this project has zero third-party Go dependencies, and `net/http.Transport` doesn't speak SOCKS5 on its own). `Probe` tries a list of URLs in order (`HealthCheckURL` then `HealthCheckFallbackURLs`) and retries each (`CheckRetries`, `CheckRetryDelaySeconds`) before giving up -- one flaky/rate-limited check endpoint or one sub-second blip shouldn't by itself read as "primary is down" |
| `internal/failover` | The failover state machine (`state.go`, pure logic, no I/O, driven via an `Actions` interface so it's unit-testable with fakes) and its wiring to real `xrayctl`/`config` (`daemon.go`). `Snapshot` also carries bounded in-memory history: the last 20 state transitions and the last 30 health-check results (outcome, latency, a short failure class) for `status`/`doctor` -- not an audit log, wiped on restart |
| `internal/diskspace` | Resolves the real filesystem behind a path (Entware routinely symlinks `/opt` to a USB mount, not the internal flash overlay) and reports free space via `statfs` |
| `internal/xraycore` | Ensures a runnable xray-core binary: fetch the vendored, size-optimised build from this repo's `xray-core/<tag>` releases (sha256-verified, smoke-tested, tried with `-test` on the config the daemon would start it with), fall back to `opkg install xray-core`. The passive path (`ensure-xray-core`, run by postinst on every agent update) keeps a working core untouched *unless* its reported version isn't the pinned tag -- then a `DefaultTag` bump lands once, still without re-downloading a current core. `opkg`-managed cores and an unreadable `xray version` are left alone |
| `internal/keenetic` | Drives the router CLI (`ndmc`): detect the LAN IP (LAN bridge only, never a loopback fallback), point Keenetic's `Proxy0` interface at the local inbound (with a read-back check), and (`routes.go`, KeeneticOS 5.0+) reconcile named DNS-based route lists -- `object-group fqdn keenetic-xray-*` + `dns-proxy route ... Proxy0` -- so selected domains/subnets go through the tunnel. All route ops are prefix-scoped and never touch lists made in the web UI. `mss.go` manages one `iptables` mangle rule (tagged `keenetic-xray-mss`) that clamps forwarded-TCP MSS on the Proxy0 path -- the PMTU black-hole fix -- installing `iptables` via `opkg` when absent. `wireguard.go` reconciles one `WireguardN` interface (marked `description keenetic-xray-wg`) as an in-router carrier into the local xray `wireguard` inbound -- KeeneticOS holds its own keypair, the public key is read back off `show interface`. `conntrack.go` runs `conntrack -F` after a routes change (no-op unless `opkg install conntrack`) so flows already open to a now-matched IP re-route on their next packet. The daemon's `reconcileOnce` (Proxy0 + routes + MSS + WG drift-check) runs on a 2-min ticker *and* on SIGUSR1 from `packaging/ndm/netfilter.d/50-keenetic-xray.sh`, which `ndm` invokes on every firewall rebuild |
| `internal/install` | The `.ipk` postinst/prerm logic: directory setup, the Mini/Full decision, and the "never overwrite an existing config.json" upgrade guarantee. `config.Save` writes via a temp file + `os.Rename`, so a power loss on a router mid-write can't truncate `config.json` |
| `internal/dnsupstream` | The ~20-resolver catalogue for the "🧭 DNS" feature (DoT SNI + DoH URL per provider) plus `ProbeAll` -- a stdlib DoT/DoH latency benchmark (`dns test`) run from the router. `internal/keenetic/dns.go` reconciles the choice onto Keenetic's `dns-proxy` (`dns-proxy tls upstream` / `https upstream …`, removal by IP resp. URL), touching only upstreams whose IP/URL is in this catalogue or `config.DNS` -- a hand-added one is never removed. See `docs/dns.md` |
| `internal/presets` + `cmd/geo-gen` | `internal/presets` embeds `data/*.lst` -- curated per-service domain and IPv4-CIDR routing lists -- plus `data/manifest.json` (name, category, kind, count, content `rev`), and exposes them to the `routes preset` CLI and the bot's 📦 Готовые списки screen; `Apply`/`Sync`/`Drift` bind a preset to a `config.RouteList` and diff it per-entry. The embed is the baseline: `SetOverlay` + `Refresh` let the daemon keep a live overlay dir (`<config dir>/presets/`) pulled from the repo's `data/` on `main` once a day (also `routes preset update` / a bot button), re-validating every fetched line through `config.ClassifyRouteEntry` and keeping the old file on a failed or collapsed fetch -- so a router gets fresher lists without a reinstall (`presets_no_auto_update` opts out). `cmd/geo-gen` (CI-only, not in the router binary) rebuilds those files from the upstreams in `data/sources.json` -- Geo-Aggregator for domains, `lord-alfred/ipranges` (+ Telegram's own list) for CIDR -- validating every line through `config.ClassifyRouteEntry`, aggregating CIDR blocks, capping, and holding the previous file when a fetch drifts too far. `.github/workflows/geo-update.yml` runs it daily and commits the refresh to `main` |
| `internal/botcontrol` | The router agent (`agent.go`, TLS-fingerprint-pinned polling client) and its command handlers (`commands.go`, thin wrappers over `internal/config`/`internal/subscription`/`internal/failover`); the control-server pieces the router never uses -- HTTP API (`server.go`), self-signed cert generation (`tls.go`), the persisted command queue (`queue.go`), and the Telegram bot (`telegram.go`) -- see `docs/bot-control-design.md` |

## Why one unified `.ipk` instead of a `curl \| sh` script

Xray installers for Keenetic commonly ship as a `curl | sh` one-liner
that fetches and runs a shell script. This project ships a single
compressed `.ipk` per architecture instead, installed with `opkg install
<file-or-url>` -- no hosted package feed required, since `opkg` can
install directly from a local file or a URL.

The Xray core is not an `opkg` dependency. The control file used to
declare `Depends: xray-core` and let `opkg` pull it from Entware's feed,
but that feed doesn't always carry a current `xray-core` for both arches,
and its ~30 MB unpacked footprint is a problem on a small internal-flash
`/opt`. Instead the postinst runs `keenetic-xray internal
ensure-xray-core`, which installs a size-optimised (UPX-packed) build
from this repo's own `xray-core/<tag>` releases -- verified against its
published sha256, smoke-tested with `xray version` and tried on the config
this version writes before it's put in place -- and falls back to
`opkg install xray-core` if that can't be fetched or won't run. On a first
install it comes after the setup, not before: the link says what the core has
to be able to do, and the wizard (`cmd/keenetic-xray/setup_core.go`) asks which
one to take. The default tag is pinned in
`packaging/xray-core/version` (== `xraycore.DefaultTag`); a router can be
opted onto a different one (the wizard, `--xray-core-tag=`, `ensure-xray-core
--tag=`, or the bot's `update_core`), stored as `config.xray_core_tag`
and applied with `Force` -- the temp-file smoke test means a bad fetch
never replaces a working core. The one before the default stays on offer by
name (`xraycore.PreviousTag`), for links the default does not get along with.
The build workflow is
`.github/workflows/xray-core.yml`. Two more builds of the same tag are opt-in
(`config.xray_core_flavor`, `xraycore.Options.Flavor`): the upstream source plus
our patch, cut down by `cmd/xray-slim`. **lite** keeps everything the config
generator can emit and is about two fifths smaller; **superlite** runs VLESS over
TCP and XHTTP only (`config.Profile.SuperliteLacks`) and is less than half the
size, so it is not given to a router whose config needs more, nor may such a
router switch on what it lacks (`internal/botcontrol/core_compat.go`).
`.github/workflows/xray-core-lite.yml` publishes them to release series of
their own, `xray-core-lite/<tag>` and `xray-core-superlite/<tag>`; see
`packaging/xray-core/README.md`.

`packaging/build-ipk.sh` builds the `.ipk` by hand: a single
gzip-compressed tar containing `./debian-binary`, `./data.tar.gz`, and
`./control.tar.gz`, in that order. **This is not the `ar`-wrapped format
`.deb` uses**, despite that being the commonly-documented convention for
`.ipk` too -- real Entware's own feed doesn't use it. That wrong
assumption originally shipped here and cost five failed real-hardware
install attempts to find: `ar t` on a real Entware-served `.ipk`
(`xray-core`'s own package, fetched directly from `bin.entware.net`)
fails with "invalid ar magic", while `tar tzf` lists its three members
directly. This is deliberately the primary path, not a fallback behind
`nfpm`: it's now verified end-to-end on real router hardware (`opkg
install` succeeds, the daemon starts via the generated init.d script),
not just structurally inspected.

## Failover state machine

Five states: `ACTIVE_PRIMARY`, `ACTIVE_BACKUP` (primary is left alone for a
while, see below), `TESTING_RECOVERY`, `CONFIRMING_RECOVERY`,
`COOLDOWN`. Health checks are a real HTTP GET through the live SOCKS5
proxy, never bare ICMP or a raw TCP connect -- those don't prove the
VLESS/TLS/auth path actually works, and ICMP is frequently filtered
independently of tunnel health anyway.

The mechanism is deliberately **asymmetric** even though the trigger
counts are symmetric (3 consecutive results, matching the original
spec): failing away from primary happens immediately on 3 consecutive
live-probe failures, with no pre-test, since there's nothing to protect
by double-checking a path already known to be bad. Failing back to
primary requires 3 consecutive successes against an *isolated, zero-risk*
throwaway `xray` instance before production traffic is touched at all,
then one live confirmation check -- and rolls back if that fails.

A return that doesn't last costs more than it brings: leaving and coming
back are two restarts of `xray`, and each cuts every open connection. So a
primary that fails its confirmation, or fails again within an hour of a
return (`relapseWindow`), is left alone in `ACTIVE_BACKUP` for
`rollback_backoff_seconds` (5 minutes), then for twice and four times that
(`Machine.primaryLost`). The wait is only worth it on a backup that works:
backup is probed all the while, and when it fails too, `TESTING_RECOVERY`
starts early. There primary and backup are asked at the same time, so that a
dead backup is no obstacle to going back; if instead backup, or another
server from the pool, works again, the rest of the wait goes on. An operator's
switch to primary, or another server as primary, ends it.

## What this project deliberately does not do

- **No geoip/geosite routing data in xray.** Outbound selection there is
  just primary-vs-backup. Which traffic reaches the local proxy port at
  all is decided outside xray: by Keenetic's own Policy-Based Routing and
  route lists (`internal/keenetic`), and, when adaptive routing is on, by
  this project's own rules -- an `ipset` of addresses that did not work
  directly and the `iptables` nat/filter rules that redirect TCP to them
  into the transparent inbound and refuse QUIC (`internal/adaptiveroute`;
  the MSS clamp in `internal/keenetic/mss.go` is one more rule of ours).
  So the project does split traffic by address and does write `iptables`
  rules; it does not use TPROXY.
- **No query IPC.** `status`/`doctor` read `config.json` directly; they
  report saved configuration, not live daemon state (uptime, current
  role, transition history). The bot-control agent doesn't need this
  either -- it runs *inside* `daemon` as a goroutine (see
  `docs/bot-control-design.md`), sharing the same in-memory
  `*failover.Daemon` rather than talking to it over IPC. There *is* a
  minimal one-way channel for the opposite direction, applying a change
  rather than reading state: `setup`/`subscription`/`proxy0`/`failover
  set` all signal a running daemon's pidfile with SIGHUP after saving,
  which reloads config.json and re-applies the current live role
  (`failover.Daemon.ReloadConfig`) -- restarting only the supervised
  xray-core child, not the daemon process. A future version could still
  add a full request/response protocol (a Unix socket) for the query
  direction, but it wasn't needed to make the CLI/wizard genuinely
  useful, so it wasn't built speculatively.
