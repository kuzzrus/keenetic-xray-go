# Handoff — Susanin adaptive routing addon

> Historical design notes. The external add-on and its installer have been
> removed. For current built-in adaptive routing, see [reference.md](reference.md).

Kickoff brief for a fresh session with no access to a previous session's
`.claude/memory/` files. Written 2026-09-13, repo at `v0.30.0` / `main`;
updated same day at `v0.30.12` after **Phase 1 was confirmed working
end-to-end on real hardware for the first time** -- see "Current
position" at the bottom for the full bug chain that took to get there.

For what this project is and the general working conventions ("делай и
сразу сливай" flow, CI checks, versioning, commit/PR trailers, language,
the `parse_test.go` CRLF gotcha), see
[`docs/HANDOFF-naive.md`](HANDOFF-naive.md) §1-2 — identical here, not
repeated.

## The task — an `internal/addons` wrapper for R17a/Susanin.Keenetic

[Susanin.Keenetic](https://github.com/R17a/Susanin.Keenetic) (MIT, C,
~v0.3.8) is a conntrack-based **adaptive router**: it watches
`/proc/net/nf_conntrack` for silent-block signals (TCP SYN retried with no
reply, a stalled TCP flow, QUIC with no reply), routes just that
destination IP through a VPN tunnel, remembers what worked (persists
across reboots), and falls back to direct if the tunnel goes down. No
domain list needed for the adaptive part -- genuinely different from this
project's own `routes`/preset-catalogue model (which needs a human, or the
daily cron, to have already decided a domain belongs in a list).

User asked (2026-09-13) whether this could run alongside/feed into our own
xray egress. Two-phase answer, full reasoning in
`.claude/memory/susanin-adaptive-routing-plan.md` (and the read-notes
`susanin-keenetic-study.md` next to it) if this session has memory access;
condensed version below if not.

### Phase 1 (this is what's being built first) — stock binary as an addon

Mirror upstream's own release tarball (not opkg-packaged, so the vendoring
model is `naive-core`'s -- fetch/verify/re-host -- not `nfqws2`'s opkg
feed), wrap it as an `internal/addons` component the same shape as
unbound/dnscrypt/nfqws2: install lays the files down and runs upstream's
own `install.sh` (it has a documented offline-from-extracted-archive mode,
see its `DEPLOY.md`), configure edits `susanin.conf`
(`KEY=value` shell format, same shape `shellConfSet` in `nfqws2.go`
already handles) plus the `vpn_always.txt`/`vpn_never.txt` lists, status/
remove wrap upstream's own `susanin.sh` control script.

**Two hard preconditions, both must be surfaced clearly to the operator,
not silently assumed:**
1. **WG-transport must be enabled.** Susanin needs a real L3 interface to
   route into via `ip route ... dev <egress>`; Proxy0 has no such
   interface (NDM's own domain-triggered redirect, not a routable one).
   WG-transport gives us exactly that (xray is the WG server, the
   Keenetic-side peer interface is what carries the traffic) -- pointing
   Susanin's `egress_interface` at it lands Susanin-routed traffic in the
   currently-live vless/naive profile with zero new xray code.
   **Auto-resolved as of the same-day follow-up (no longer a manual
   step when this holds)**: `Install()` calls `internal/keenetic.
   ActiveWGIface` (finds the interface carrying `WGIfaceMarker` without
   allocating a new slot the way `FreeWireguardIface` would) then
   `InterfaceOSName` and, if both resolve, writes `egress_interface` and
   brings the data plane up itself -- best-effort, any failure anywhere in
   that chain just falls back to today's manual path silently (Install
   must never fail over a convenience step). `internal/addons` deliberately
   has no access to `*config.Config` (established pattern -- addons are
   decoupled from keenetic-xray's own config, same as nfqws2's
   `isp_interface=`), so this discovers the marked interface directly off
   the router's own running config rather than reading
   `WGTransportConfig.Iface`. Manual `addon configure susanin
   egress=<iface>` remains the fallback/override for WG-transport-not-yet-
   enabled, or a different intended egress.
   **`InterfaceOSName` does NOT read the `interface-name:` field of `show
   interface` anymore** (it did originally; confirmed wrong on real
   hardware, see the bug chain below) -- it reads the interface's own
   `address:` field and finds which real kernel device currently carries
   that exact address via a new `ip -o addr show` scan
   (`kernelIfaceByAddress` in `internal/keenetic/wireguard.go`).
2. **Keenetic's own DNS-based routing must be off** while this addon is
   active, per upstream's own README -- that's the exact mechanism our
   `routes`/Proxy0/preset-catalogue system depends on. Not automated
   (deciding to disable unrelated router config isn't this addon's call);
   the addon's `About()`/install flow must say so plainly.

### Phase 2 (bigger, NOT started, don't build until Phase 1 has proven out)

Port the classifier (`FAST`/`SOFT`/`JUDGE` thresholds,
`untested -> test -> ok` + `cooldown` states) to Go, feed it into xray's
own `dokodemo-door` inbound (`followRedirect: true`, config JSON shape
verified directly against `infra/conf/dokodemo.go` at our pinned
`xraycore.DefaultTag` -- `{"network":"tcp,udp","followRedirect":true}`, no
routing block needed, same no-routing-config default-outbound design
`GenerateXrayConfig` already has) via `iptables -t nat ... -j REDIRECT`
into our own mangle/ipset chain. Removes both Phase 1 preconditions (works
with any transport/outbound, doesn't fight `routes` since it only acts on
traffic that reached DIRECT unmatched) but needs real hardware recon first
(REDIRECT+FASTNAT interaction, UDP/QUIC REDIRECT reliability, legacy
iptables target availability) -- same discipline as the DNS/RCI/WG/nfqws2
arcs. See the plan file for the full risk list.

### Vendoring facts (verified against the real upstream repo, not guessed)

- Release assets: `susanin-keenetic-deploy-<upstream-arch>.tar.gz`
  (`aarch64`/`mipsel`/... naming, upstream's own convention) + one shared
  `SHA256SUMS` (standard `sha256sum` format, all arches). Tarball is flat
  (`./susanin-agent`, `./install.sh`, `./susanin.sh`, `./datapath.sh`,
  `./update.sh`, `./uninstall.sh`, `./config.example.conf`,
  `./vpn_always.txt`, `./vpn_never.txt`, `./DEPLOY.md`) -- no subdirectory.
- `susanin-agent` (mipsel v0.3.8): 827 KB, statically linked, not
  stripped. `.github/workflows/susanin-core.yml` re-tars the whole layout
  **unmodified** -- deliberately **not** UPX-packed: a real attempt at it
  (`--lzma` on the aarch64 build) produced a SIGILL under
  `qemu-aarch64-static` specifically (plain UPX on mipsel packed and ran
  fine), caught by actually dispatching the workflow, not assumed. Not
  worth chasing down for what a ~800 KB binary would save; xray-core/
  naive-core UPX-pack because their unpacked sizes (tens of MB) actually
  matter.
  `susanin-agent version` prints a bare version string and exits 0
  (confirmed from `src/main.c`) -- the smoke-test / `Version()` hook.
- Upstream's `install.sh` supports a fully offline, non-interactive mode:
  run it from the extracted tarball directory (it detects
  `susanin-agent` next to itself and skips downloading) with `--yes`.
  LAN interfaces/subnets auto-detect from `ip route` (looks for `br*`
  first) even non-interactively -- **`--egress` does not auto-detect
  usably for us** (its regex looks for `nwg`/`wg[0-9]*`/`amnezia`/`ovpn`-
  named interfaces and falls back to an interactive `/dev/tty` picker,
  which `die`s with no tty -- exactly the case when driven by our own
  addon/bot automation), so it must always be passed explicitly.
- `susanin.conf` is `KEY=value` shell format (`egress_interface`,
  `lan_interfaces`, `lan_subnets`, `health_probe`, `ok_ttl`,
  `vpn_always_file`, `vpn_never_file`, ... -- full list in upstream's
  README "Конфиг" table). Existing config/lists are never overwritten on
  reinstall unless `--force`.

## Current position

**Phase 1 shipped in one PR.** `.github/workflows/susanin-core.yml` +
`packaging/susanin-core/{version,README.md}` (mirror workflow, run for
real -- verify it's green before trusting `susanincore.PinnedVersion`
points at a real release). `internal/susanincore` (`Ensure` -- fetch,
verify, extract to a scratch dir, smoke-test `susanin-agent version`;
deliberately does *not* manage a fixed install location or know about
install.sh -- that split mirrors internal/naivecore's own scope, just one
level earlier since this asset is a tarball with its own installer inside).
`internal/addons/susanin.go` (`Addon` impl: `Install` runs upstream's
`install.sh --yes --no-start --prefix /opt/susanin` (two args -- upstream's
arg parser is a plain `case "$1" in --prefix) PREFIX="$2"; shift ;; ...`,
no GNU `--flag=value` support, see the 2026-09-13 bug note below) from the
extracted scratch dir then discards it; `Configure` requires `egress=` and
writes `susanin.conf` via the existing `shellConfSet` helper nfqws2 already
uses, then runs `susanin.sh install` (data plane: iptables chain, ip
rules/routes, ipsets -- idempotent, distinct from the daemon process) and
only then `susanin.sh restart`; `Remove` gates on `susaninVersion`
succeeding -- consistent with `naiveCoreAddon`'s idempotent-remove
precedent -- and runs `uninstall.sh` (which itself tears the data plane
down via `datapath.sh down`); `Status`/`Detect` read `egress_interface`
out of the config to report "not configured yet" before ever shelling out
to `susanin.sh status`).

**Three live bugs found and fixed post-ship (2026-09-13, on real hardware),
all from the same root mistake -- trusting the wrapper's own shape instead
of checking upstream's actual scripts/parsers byte-for-byte:**
1. `--prefix=/opt/susanin` (one combined arg) hit upstream's `unknown arg`
   fallback -- its case-statement parser only accepts `--prefix DIR` as two
   separate args. The shipped test had asserted the same wrong combined
   form as "expected", so it never caught this.
2. `Configure` only ever ran `susanin.sh restart` (daemon process only).
   `susanin.sh install` (-> `datapath.sh up` + `$BIN setup`) is a *separate*
   upstream command that actually creates the data plane, and nothing in
   Phase 1 ever called it -- so the daemon ran (or tried to) against a data
   plane that never existed. Fixed by calling `install` before `restart` in
   `Configure`.
3. `Remove` (🗑 Удалить in the bot) stopped the daemon and tore down the
   data plane, but never actually deleted anything -- looked like a no-op.
   Cause: upstream's `uninstall.sh` runs under `set -e` and, unconditionally
   (not inside an `if`), does `[ -f "$INITD" ] && rm -f "$INITD" && say
   ...` where `INITD=/opt/etc/init.d/S94susanin`. Confirmed against the
   real upstream deploy tarball (`tar -tzf` on the actual release asset)
   that it does **not** contain `S94susanin` at all -- that file lives only
   in the git checkout's `init/entware`/`init/openwrt`, for someone
   following the full manual DEPLOY.md flow by hand. So `install.sh`'s own
   `[ -f "$DIR/S94susanin" ]` copy-if-present guard never fires for us
   either, `$INITD` never exists on a router this addon installed, and
   that bare `[ -f ... ] && ...` statement's non-zero exit aborts
   `uninstall.sh` right there -- before it ever reaches the real `rm -rf
   "$PREFIX/bin" "$PREFIX/tools"` a few lines down. Fixed by having
   `Remove` touch an empty placeholder at `$INITD` before calling
   `uninstall.sh` -- upstream's own script then removes it as part of its
   normal cleanup, no patch to upstream's file needed.

**Known, not yet fixed**: bug #3's root fact -- `S94susanin` is never
present on a router this addon installed, at all, ever -- means susanin
currently has **no boot-time start of any kind**, not "starts but doesn't
reassert the data plane" as previously (incorrectly) noted here. A router
reboot leaves susanin fully stopped until the operator manually reopens
🧩 Дополнения → Susanin and reconfigures. Candidate fixes: hook susanin's
presence+data-plane into this project's existing `routerReconcileLoop`/
ndm-event self-heal (same mechanism that already re-asserts MSS clamp/
routes/WG-transport) rather than trying to install upstream's own
`init/entware/S94susanin` (which itself would still need the same `install`
step #2 fixed for, so reconcile-loop is likely the more complete fix
either way). Not built yet.

**No separate CLI command was added** (no `ensure-susanin-core` mirroring
`ensure-naive-core`) -- deliberately: naive-core needed one because
`internal/failover`'s sidecar manager references the bare binary directly
and points operators at that exact command in its own error text; nothing
in this project's own code needs susanin-agent present outside the addon's
own `Install`, so the already-generic `addon install susanin` /
`internal/botcontrol`'s 🧩 Дополнения screen (both dispatch over
`addons.All()`/`addons.Find()`, confirmed by reading `cmd/keenetic-xray/
addon.go` and `internal/botcontrol/telegram_addons.go` -- neither needed
any change) is the whole interface, on both CLI and bot, with zero
susanin-specific wiring beyond the `Addon` implementation itself.
Confirmed (by reading `openAddonScreen`/`addonScreenKB` in
`telegram_addons.go`) that the bot's component screen shows `About()` --
and therefore both hard preconditions -- *before* the "⬇️ Установить"
button is ever reachable, not just documented somewhere separate.

Tests throughout (`internal/susanincore`, `internal/addons`) pass; full
repo `go build`/`go vet`/`go test` green.

**Mirror workflow dispatched for real and confirmed green (v0.30.1),
after two real bugs found by actually running it rather than trusting the
YAML on paper** (PRs #139, #140): the re-tar step originally packed
archive members as `./susanin-agent` (from `tar -czf out.tar.gz .` inside
the extracted dir), but the smoke-test step's named-member extraction
needed an exact `susanin-agent` match -- fixed by globbing (`tar -czf
out.tar.gz *`) instead. Then UPX `--lzma` on the aarch64 build produced a
SIGILL under `qemu-aarch64-static` (mipsel's plain UPX packed and ran
fine) -- not worth chasing for an 827 KB binary, so UPX packing was
dropped entirely; the workflow now re-hosts upstream's tarball verbatim.
`susanin/v0.3.6` has all 6 assets (both arches) as of this note. **Phase 1
is now actually done, not just merged.**

## 2026-09-13 live debugging arc -- Phase 1 confirmed on real hardware

Same day as the doc's initial write, the operator actually installed and
configured Susanin on a real router (aarch64, KeeneticOS, WG-transport
already active) via the bot. **Six more real bugs** surfaced in quick
succession -- each found by reading upstream's actual scripts/source
end-to-end against live command output, never guessed, same discipline
as the three bugs above. End state: `susanin.sh status` shows the data
plane fully `OK` (chain, PREROUTING jump, both `ip rule`s, default route
in table) and `daemon: RUNNING` with a populated cache
(`susanin_ok_tcp`/`_udp` in the hundreds from `vpn_always.txt`
resolving) -- **the first genuine end-to-end confirmation of Phase 1**,
not just QEMU/mirror-verified.

1. **(#150) Install unreachable on an already-installed router** --
   `addonInstall` in both dispatchers (`cmd/keenetic-xray/addon.go`,
   `internal/botcontrol/addons.go`) short-circuited on `Detect().Installed`
   before ever calling `Install()`. Harmless for opkg-based addons, but
   made the egress auto-resolve above unreachable for a router that
   already had the binary -- exactly the case that needed it. Every
   addon's own `Install` is already safe to re-run, so both dispatchers
   now always call it, keeping "already installed" only in the message.
2. **(#150) `ipset`/`conntrack` never installed** -- upstream's own README
   lists both as hard Entware requirements; neither upstream's scripts nor
   this addon ever installed them, so the data plane died with "ipset not
   found" the first time anything tried to bring it up. `Install()` now
   `opkgInstall`s both first.
3. **(#151) `looksLikeNDMName` heuristic was itself wrong** -- shipped in
   #148 on the assumption that a Keenetic WireGuard interface's kernel
   device name always differs from its NDM name (e.g. `nwg0` vs
   `Wireguard3`). Disproven on real hardware: `ndmc -c show interface
   Wireguard3` came back with `interface-name: Wireguard3` -- the
   identical string -- on this router/firmware. The heuristic was
   rejecting a manually-typed value that was actually correct. Removed;
   a manual `egress=` value is now accepted as typed, `datapath.sh`'s own
   bring-up is the only real judge.
4. **(#152) `interface-name:` isn't reliably the kernel name at all** --
   one step further: on this same router, `ip addr show Wireguard3`
   answered "can't find device" despite `show interface` reporting
   `interface-name: Wireguard3`. The real kernel device (found via
   `ip -o link show`, cross-checked by MTU 1280 + `UP,LOWER_UP`) was
   `nwg3` -- a completely different string. `InterfaceOSName` no longer
   trusts that field at all; it resolves the interface's `address:` field
   and finds which real kernel device currently holds that exact address
   (`kernelIfaceByAddress`, a new `ip -o addr show` scan) -- correct by
   construction, independent of NDM's naming convention for a given
   firmware/interface type.
5. Ruled out, for the record (each verified, each a dead end): `ip route
   add default dev nwg3 table 100` run *by hand* always succeeded cleanly
   -- table 250 vs 100 made no difference, installing Entware's `ip-full`
   (real iproute2, confirmed via the actual package index) over the base
   busybox `ip` made no difference, `nwg3`'s kernel flags were confirmed
   `UP,LOWER_UP` throughout. None of these were the bug -- but each was a
   real, necessary elimination, not wasted motion, because the eventual
   root cause (#6) meant *every* automated attempt failed identically to
   every manual isolation test succeeding, which is what pointed at "the
   invocation path itself must differ" rather than at the interface/table.
6. **(#153) THE root cause -- upstream's own `tools/susanin.sh` `install`
   case doesn't thread its own config through:**
   `install) sh "$TOOLS/datapath.sh" up; "$BIN" setup ;;` -- two commands.
   Only the second (`$BIN setup`, `backend_provision`/`set_env()` in
   `src/backend.c`) exports `SUSANIN_EGRESS`/`SUSANIN_LAN` from the loaded
   `susanin.conf`. The first, bare `datapath.sh up` call sees neither and
   silently falls back to `datapath.sh`'s own hardcoded default (egress
   `nwg0`) -- regardless of what's configured. `susanin.sh` runs under its
   own `set -eu`, so when that first call fails, it aborts right there,
   never reaching the second command that would have gotten it right.
   Live, `nwg0` existed but was administratively down (confirmed via
   `ip -o link show`: no `UP`/`LOWER_UP`), so "RTNETLINK answers: Network
   is down" was a true, honest error -- just about the wrong interface.
   Reproduces identically for a manual `sh susanin.sh install`, which is
   why #5's isolation tests kept coming back clean: it was never about
   automated vs. manual invocation. Fixed without touching upstream's
   file: `susaninApply` now calls a new `runScriptEnv` (sets
   `SUSANIN_EGRESS`/`SUSANIN_LAN`, read back from `susanin.conf`, in the
   child's own environment before running `susanin.sh install`/`restart`)
   -- a shell script's children inherit its environment, so the bare
   `datapath.sh up` call *inside* `susanin.sh` sees them too.

**Non-issue, for the record**: `engine_run` (`src/engine.c`) logs
`ERR: datapath provisioning failed` once at daemon startup if its own
redundant `backend_provision` call loses a race (seen once, likely
coincident with unrelated WireGuard handshake retry activity in `dmesg`
during this same debugging session) -- confirmed from source this is
non-fatal (`slogf` only, no exit) and self-heals via the engine's own
15-second `backend_ready`/re-provision reconcile loop either way.

**Corrected by a later PR (#155, same day)**: boot-time persistence is no
longer "not fixed" -- `EnsureSusaninRunning` hooks into
`cmd/keenetic-xray`'s existing periodic router-reconcile loop and starts
the daemon if it's installed+configured but not running. Superseded the
note that used to be here.

**Still known, not yet fixed**: manual `vpn_always.txt`/`vpn_never.txt`
list editing (currently SSH-only, no bot/CLI convenience).

Not done, not attempted: anything from Phase 2 (still just the plan in
memory).

## 2026-09-14 -- health-check is structurally incompatible with this project's WG-transport, forced off

Continuing the same live-hardware session (one day later). With Phase 1
confirmed working end-to-end, the operator hit a real, reproducible "works
for ~20 seconds after every restart, then goes back to doing nothing"
pattern -- traced fully before touching any code, same discipline as the
six bugs above.

**Root cause, confirmed against real upstream source (`src/health.c`,
`src/engine.c`) and real hardware (`ping -I <egress> 1.1.1.1`: 100% loss;
`curl --interface <egress>`: 200, full speed, same tunnel)**: upstream's
health-check is a raw ICMP ping to `health_probe`'s targets. This
project's WG-transport egress is xray's own WireGuard *inbound*
implementation (userspace, not a kernel WG pair) -- it proxies real
TCP/UDP application traffic fine but never replies to ICMP through the
tunnel at all. `engine_run`'s main loop calls `health_probe()` every
`health_interval` regardless of state; each miss increments a counter,
and once it reaches `health_miss_debounce` (upstream default 4, so ~20s)
the engine sets `tunnel_up = 0`, logs `"tunnel DOWN, fail-open DIRECT"`,
and flushes every ipset (`backend_ipset_flush`). Critically, `tunnel_up`
also gates the *entire* per-destination classifier
(`clr_fast`/`clr_soft`/`clr_judge` in the main loop all check it, not
just whether to route already-confirmed destinations) -- and recovery
requires a *successful* ICMP reply, which this tunnel will never produce,
so once tripped it never self-heals. Net effect: since `tunnel_up` starts
at 1 on daemon start, susanin classifies and routes correctly for the
first ~20 seconds after every restart, then permanently stops doing
anything until the next manual restart. This explains both the "empty
ipsets whenever anyone checks" symptom and the "brief flash of a working
preview, then nothing" one the operator described -- both are the same
fail-open cycle, not two different bugs.

**Fix**: `susaninApply` (shared by `Configure` and `Install`'s
auto-configure) now unconditionally forces `health_miss_debounce=999999`
into every write to `susanin.conf`, regardless of what the caller's own
`set` asked for. This isn't a per-router tunable -- it's a structural
mismatch between upstream's ICMP-based health-check and how *this
project's* WG-transport is implemented, so it applies to every
installation using it, not just misconfigured ones. Verified live: after
applying manually and restarting, `susanin.log` showed continuous
`AUTO-SUSANIN: FAST/CONFIRMED` classifier activity for 9+ minutes with no
further `tunnel DOWN`, and `susanin_ok_tcp` went from empty to 300+
real entries (Telegram's `149.154.x.x`, Meta's `31.13.72.x`/`157.240.x.x`,
plus a large stretch of Google ranges from `vpn_always.txt`). Telegram and
Instagram access were confirmed working end-to-end on the phone afterward.

**Separate, non-bug finding from the same test**: YouTube video playback
and Speedtest still didn't work even with the classifier running
correctly. Not a bug -- both serve their actual payload from a large,
per-session-dynamic pool of server IPs (YouTube: per-edge hostnames like
`rr3---sn-xyz.googlevideo.com`, resolved fresh per session; Speedtest:
geographically-distributed third-party test servers, chosen per run).
Susanin's reactive per-IP classifier can only ever catch up to *already
observed* destinations -- it structurally cannot pre-empt a pool this
large and this dynamic. This project's own domain-based routing
(`routes`/`presets` -- `youtube` and `speedtest` are already in the
catalogue, see the geo-presets arc in [[bot-feature-roadmap]]) doesn't
have this limitation: it snoops the live DNS *query* for any subdomain
matching the object-group's pattern, so a never-before-seen
`rr3---sn-xyz.googlevideo.com` is caught the moment it's looked up, not
after the fact. `About()` now says this plainly: Susanin is for the
unpredictable long tail not already in a domain list, not a replacement
for domain-based routing on large, well-known CDN-backed services.

## 2026-09-14 -- mirrored v0.3.8, which restores a real classifier regression relevant to the YouTube/Speedtest finding above

Checked upstream for updates past the v0.3.6 pin: v0.3.7 (2026-09-13) was
already confirmed text/docs-only (`gh api .../compare/v0.3.6...v0.3.7`,
matches the entry above). **v0.3.8** (2026-09-14) is not cosmetic --
`src/classifier.c` diff (+99/-6) restores `TCP-LATE-STALL`/
`QUIC-LATE-STALL` detection (a flow that got a reply and then went quiet
-- the classic DPI-throttle pattern) that had been *removed* as part of
v0.3.5's "tightened candidate logic" (only fully silent flows qualified as
candidates from v0.3.5 through v0.3.7). Upstream's own changelog names the
exact regression this caused: YouTube preview/video and x.com/Instagram
media auto-learning stopped working between v0.3.5 and v0.3.8.

This directly touches the "YouTube video/Speedtest -- not a bug,
structural" finding in the section above, which was tested against the
v0.3.6 pin -- i.e. *with* this regression still in place. The "large,
per-session-dynamic IP pool" reasoning likely still holds for full video
playback (no per-IP pin helps against an edge IP never seen before), but
some of what was actually observed (previews specifically, and the
x.com/Instagram media symptom) may have been this regression rather than
a structural limit. Not re-tested on hardware yet -- worth doing once this
pin is live, before restating the earlier finding as settled.

Mirrored and smoke-tested (both arches, QEMU): `susanin/v0.3.8` has all 6
assets. `susanin-agent` size essentially unchanged (827168 B mipsel,
851088 B arm64) despite the classifier diff -- the UPX-packing conclusion
above still holds. `PinnedVersion`/`packaging/susanin-core/version`
bumped v0.3.6 -> v0.3.8 in the same PR.

## 2026-09-14/15 -- Phase 2 first real-hardware round: three bugs, none of them where it looked like at first

`transport adaptive on` (steps 1-5, shipped same day as the section
above) looked completely dead on the user's router: `transparent-in`
never appeared in any `/proc/net/tcp[6]`/`udp[6]` listener dump across
several fresh restarts, and (at the time) `daemon.log` showed nothing
from xray-core itself, not even its own startup banner -- suggesting a
silent xray-core-side failure to bind the dokodemo-door inbound.

**It wasn't that.** Chasing why *no* xray-core diagnostic output showed
up anywhere surfaced the actual first bug: `xrayctl.Supervisor` (the
thing that runs the supervised xray-core child) only ever wired
`cmd.Stderr`, never `cmd.Stdout`. xray-core's default log handler
(`LogType_Console`, confirmed against the real running version's source
-- `v26.9.9`, notably *not* this project's stable pin `v26.3.27`, worth
remembering next time a "read the source" investigation needs the right
tag) writes both access logs and warning/error diagnostics to the
child's **stdout**, not stderr, whenever the generated config's `"log"`
section has no explicit `access`/`error` file paths -- which ours
doesn't. Go connects an unset `cmd.Stdout` to `/dev/null` by default, so
*any* startup complaint xray-core itself printed was silently discarded,
completely independent of whatever the real dokodemo-door problem was.
Fixed (`#166`): both streams now go to the same writer.

With that blind spot gone, `daemon.log` started showing xray-core's own
startup line -- but still nothing about a dokodemo-door failure. That's
because there wasn't one: the second bug was in *this* project.
`transport adaptive on`'s CLI message ("применено на лету, рестарт не
нужен") SIGHUPs the running daemon, which calls `Daemon.ReloadConfig` --
and `ReloadConfig` only re-ran `SwitchLiveTo` (the call that actually
regenerates `xray-production.json` and restarts the supervised xray-core
child) when *both* a primary and a backup profile were configured. A
single-profile setup (no backup -- a normal, fully supported mode, see
`Run`'s own "no backup -- supervising primary" branch) has no backup by
design, so the "live reload" the CLI promised silently never touched
the running xray-core process at all: `AdaptiveRoute.Enabled` flipped to
`true` on disk, but the already-running child never saw it. A **full**
daemon restart (`S99keenetic-xray restart`, not the SIGHUP path) worked
immediately -- `Run()` calls `SwitchLiveTo` unconditionally on startup,
regardless of backup. Fixed (`#167`): dropped the `Backup() != nil`
requirement: `SwitchLiveTo` never needed it either (it already no-ops
cleanly on a nil profile for whichever role is live). This bug wasn't
specific to adaptive routing -- it silently affected *every* config
field `GenerateXrayConfig` reads (MSS clamp, WG transport, ports, ...)
for any single-profile user's "live" CLI changes.

Confirmed on hardware once both fixes were live: `transparent-in`
started accepting and proxying real connections (Facebook/Instagram,
Telegram, Google/YouTube all observed in `daemon.log`) immediately after
a full restart.

**Third finding, not a bug in either project:** even working correctly,
individual IPs the classifier catches from Instagram/Netflix-style
traffic often don't visibly help -- by the time FAST/SOFT/JUDGE
individually confirms one address, a retry has frequently already moved
on to a sibling address nothing has flagged yet (these CDNs fan a single
page/session out across dozens of rotating edge IPs). Same structural
class as the YouTube/Speedtest finding above, just less obvious because
the log genuinely does say "redirecting" -- the redirect worked, it just
didn't cover the *next* request. `net.netfilter.nf_conntrack_tcp_loose`
was checked and ruled out (already `1` on this router) as an alternative
explanation before landing on this one.

Addressed with a new, upstream-has-no-equivalent classifier pass,
`ClrBlockPromote`: once >= `Config.BlockThreshold` (default 4) distinct
addresses inside the same `Config.BlockCIDRBits`-bit network (default
/24) are individually *confirmed* (state.OK only, never provisional
state.Test -- promoting a whole subnet off unverified signals risks
pulling unrelated same-subnet traffic through the tunnel) have needed
the tunnel, the whole network is redirected at once instead of waiting
for every remaining address in it to each earn its own promotion.
Deliberately much simpler than per-IP state: no JUDGE-style verify/fail
path, just a flat `Config.BlockTTL` (default 30m) re-justified from
scratch on every pass. Required switching `internal/adaptiveroute`'s
ipset from `hash:ip` to `hash:net` (accepts a bare IP as an implicit
/32 *and* an arbitrary CIDR in the same set -- no second set, no
dataplane change beyond the create call). Not yet verified on hardware.

Also actioned in the same round, unrelated to the classifier: the
existing curated `instagram`/`instagram-ip` presets (74 domains + 27
Meta CIDR ranges, `routes preset add instagram --ip`) cover the
Instagram case today without waiting on block-aggregation at all --
proactive and already-curated beats reactive-and-just-improved for a
known, cataloged service. Block-aggregation's actual value is the
long tail nothing has cataloged, which is Susanin's whole reason to
exist in the first place (see the "Susanin is for the unpredictable
long tail" framing above).

## 2026-10-25 -- QUIC (UDP/443) is rejected, not REDIRECTed

The hardware recon at the top of this file listed "UDP/QUIC REDIRECT
reliability" and the first live tests only proved a UDP datagram *arrives*
at a plain listener. It never arrives *usefully* at xray: REDIRECT cannot
carry UDP into the dokodemo-door inbound. For TCP the inbound recovers the
real destination from the conntrack entry (`SO_ORIGINAL_DST`); for UDP it
only has the `IP_RECVORIGDSTADDR` of the datagram it received, and after a
REDIRECT that is the router's own address and the redirect port (netns
bench plus xray's `transport/internet/udp/hub_linux.go`). So every
redirected QUIC datagram was forwarded through the tunnel to the router
itself and died, and a client fell back to TCP only after its own QUIC
timeout.

`internal/adaptiveroute` therefore no longer redirects UDP at all. Per LAN
interface it installs, besides the two TCP REDIRECTs (80, 443), one rule in
`filter/FORWARD` inserted at position 1:

    -i <lan> -p udp -m set --match-set keenetic_xray_adaptive dst --dport 443
    -m comment --comment keenetic-xray-adaptive
    -j REJECT --reject-with icmp-port-unreachable

Reject, not drop: the ICMP error makes the client's fallback to TCP
immediate (Tachyon's `disable_quic` and KvasPro do the same; see
`tachyon-study`). It is scoped to the same set and interfaces as the
REDIRECT -- rejecting QUIC for traffic that really goes direct would break
QUIC that works. `EnsureRedirect` clears the old UDP REDIRECT of an earlier
version on its way; `RedirectInPlace` treats a leftover one as drift;
`ClearRedirect` (adaptive off, the AR-09 fail-open to DIRECT) removes the
reject too; `EnsureIPSet`'s destroy-and-recreate clears it before the
destroy (a rule referencing the set blocks `ipset destroy`); the ndm
`netfilter.d` hook already signals the daemon for `filter` rebuilds.

The reject is best-effort: a router whose iptables lacks the REJECT target
keeps its TCP REDIRECT, `QUICRejectProblem()` says why, and
`RedirectInPlace` stops demanding the rule (otherwise reconcile would
rebuild a working REDIRECT every two minutes for nothing).

Verified on a real Linux kernel (Ubuntu 6.8, iptables-nft) in three network
namespaces driving the real functions: member UDP/443 is refused in ~0 s,
UDP/5000 and a non-member are untouched, member TCP/443 is REDIRECTed and a
non-member goes direct, the old UDP REDIRECT reproduces as a timeout and is
gone after `EnsureRedirect`, drift is noticed and repaired, `ClearRedirect`
restores the direct path for both protocols, and the stale hash:ip set
upgrade still works with both rule kinds present. Not verified on a Keenetic:
the `-I FORWARD 1` position against NDM's own FORWARD chain and the
availability of `ipt_REJECT` in its kernel -- check with
`iptables -S FORWARD | head -3` and a QUIC client on a promoted address.

## 2026-10-26 -- what is redirected and why, and a never-route list

The first real `ipset list` + log dump from a router (29 addresses, 36
"redirecting" lines) could not answer the one question that decides whether
the detector needs tuning, and nothing could correct a false positive short
of `flush`. Counting it by hand: 9 of those addresses were confirmed, 20 had
simply lapsed -- a probation that got no verdict, which the log never said.
This round makes that visible and gives the operator a lever. It changes no
detection threshold.

**Reasons.** Every `classifier.Action` now carries a `Tier` (probation /
confirmed / block) and a `Reason` (`silent-syn`, `closed-no-reply`,
`quic-no-reply`, `tcp-stall`, `late-stall`, `judged-good`, `judged-failed`,
`ok-failed`, `ok-refresh`, `block-widen`, `excluded`); a probation's AddIP
also carries the flow that tripped it, so the log can name the LAN client.
(`quic-no-reply` is no longer produced, see 2026-12-27 below.)
The first words of the log lines are unchanged:

    adaptive-route: redirecting 1.2.3.4 [probation 60s: silent-syn, client 192.168.1.50 tcp/443]
    adaptive-route: redirecting 1.2.3.4 [confirmed 6h: judged-good]
    adaptive-route: no longer redirecting 1.2.3.4 [judged-failed]
    adaptive-route: last hour: 14 probations -> 3 confirmed, 9 lapsed without a verdict, 2 failed; ...

`State.Expire` now returns what lapsed, which is how a probation that nobody
judged is counted. A failed `ipset add` is logged as a failure instead of a
"redirecting" line.

**Counters and notes** live in memory only (`internal/adaptiveroute/stats.go`):
ten-minute buckets for the hour and day windows, plus a per-address note
(tier, trigger, client, hostname for l7sni) bounded at 512. After a restart
the entries in the loaded classifier state get a "restored" note so the list
does not call everything unmarked. Nothing here writes to flash. The daemon
also publishes a copy to `/tmp/keenetic-xray-adaptive.json` (RAM disk, at most
every 15 s and only after a change) because `transport adaptive list` is a
different process and cannot see the daemon's memory.

**Never-route list.** `adaptive-exclude.txt` next to `config.json`, one IPv4
address or a.b.c.d/nn network per line, `#` comments, at most 512 entries,
nothing wider than /8. A file of its own on purpose: the bot handler keeps a
private copy of the config and saves the whole struct, so a list kept in
`config.json` would be wiped by the next unrelated bot setting. The classify
loop re-reads it by mtime. It is enforced in five places:

- ClrFast / ClrSoft never classify an excluded address (`Config.UserExcluded`,
  folded into the same gate as the Russian-range veto);
- ClrBlockPromote never widens into a block that overlaps one
  (`UserExcludedOverlap`; a known-range match falls back to the naive block
  first, exactly as for the Russian-range veto);
- `ClrPurgeExcluded` takes back what was admitted before the list changed --
  probation, confirmed, watch, cooldown and promoted blocks -- and the loop
  runs it on a change and once at start, so a list edited while the daemon was
  down is enforced;
- `adaptiveroute.SweepExcluded` removes ipset members the classifier never
  tracked (l7sni additions, leftovers of a restart);
- l7sni drops a routes-list match on an excluded address (and says so, at
  most once per address per ten minutes).

Established connections are torn down so the next attempt really goes direct:
`keenetic.DeleteConntrackToward` is one `conntrack -D -d <ip>` for an address;
`conntrack -D` cannot target a subnet, so for a network it reads
`/proc/net/nf_conntrack` and deletes each flow heading into it by its
5-tuple (capped at 500). The Russian-range veto is deliberately not swept.

**Surfaces.** Bot: 🎯 Адаптивная маршрутизация gains 📋 Что перенаправлено
(paged list, counters for the hour/day, a card per entry with
«Исключить адрес» and, for a bare address, «Исключить всю /24») and 🚫
Исключения (paged, ↩️ returns an entry); the 📊 Показать status line now splits
the redirected set by tier and shows the counters. CLI: `transport adaptive
list | excluded | exclude <ip|cidr>... | include <ip|cidr>...`. Router
actions: `adrt_list`, `adrt_excl`, `adrt_incl`, `adrt_exlist`.

**Verified** on a real Linux kernel (Ubuntu 6.8, real `ipset`): the member
parser against real `ipset list -output save` output -- which found that an
element without a timeout is printed as `timeout 0` (the kernel reports a real
remaining time under a second as 1 so that 0 stays unambiguous), so `0` means
permanent, not "0 seconds left" --, the sweep of a subnet around an excluded
address and of addresses inside an excluded network, the whole
exclusion-change path against the production set name (classifier state,
ipset, notes, counters), and `go test -race ./...`. Not verified on a
Keenetic: the bot screens against a live daemon, the snapshot file under the
router's `/tmp`, `conntrack -D` from this code path.

**Not done, deliberately.** An hourly/daily Telegram digest, active
direct-versus-proxy verification of a probation (it conflicts with the 500 ms
reaction goal and needs its own design), and any threshold tuning: the lapsed
count exists to say which of the three is worth doing, and only real traffic
can answer that.

## 2026-12-27 -- an honest verdict, and outages stop counting as blocks

"Confirmed" used to mean nothing. A redirected connection ends in our own
xray, which accepts every connection and acknowledges every request by
itself, so the old test for success ("two reply packets") held for any
address the moment a client connected to it. Nothing was ever judged failed.
Meanwhile two of the five detectors fired on healthy traffic all day long, and
those two made up 64 % of all probations. From the log of the live router, 1133
of them:

| trigger | probations | what it really was |
|---|---|---|
| `closed-no-reply` | 385 | any connection its own client cancelled, which programs do all the time to the losers of a race. Done on purpose, it put a healthy site into the tunnel 3 times out of 3 |
| `quic-no-reply` | 341 | any QUIC handshake, for the length of one round trip: 4 healthy QUIC servers out of 4 got listed |
| `silent-syn` | 227 | a blocked address, or any address at all while the provider was down |
| `tcp-stall` | 136 | the same, or a large first flight whose answer was still on its way |
| `late-stall` | 44 | the same, or two harmless moments some seconds apart |

**What conntrack can prove.** The source port of the replies tells whether a
connection went through the tunnel: xray's own port is the trace our REDIRECT
leaves (`viaTunnel`). Its counters cover whole packets, so "did any data come
back" is worked out from their weight: more than bare packets of that number
could weigh (`received`, `silent`, `asked` in `internal/classifier/evidence.go`).

**The rules now.**

- `silent-syn`: the SYN was repeated, and the repeated one went unanswered
  for a whole look (half a second) as well.
- `closed-no-reply`: a reset in answer to a request. Two replies at least: with
  only the SYN-ACK there, it was the client who hung up.
- `quic-no-reply` is gone. A dead QUIC path says nothing about TCP, the only
  thing the tunnel carries. The name stays known for what older agents report.
- `tcp-stall`: a request with nothing but ACKs back, across two looks.
- `late-stall`: as before, but the later packet has to go unanswered for a
  whole look.
- A connection whose client has not sent anything for 5 seconds is no evidence
  of anything: nobody is asking any more.
- Confirmed: data came back *through the tunnel*. Failed: requests waited there
  for 6 seconds in all while others were being answered; out for 5 minutes, or
  for 30 seconds if the tunnel answered nobody at all in that time.
- A confirmed address is dropped after 10 seconds of the same, but only while
  the tunnel demonstrably worked for others.

**An outage looks exactly like a block**: every address goes silent, directly
and through the tunnel, and when the connection is back the answers come
through the tunnel, because that is where everything has been sent meanwhile.
So silence is held against an address only if somebody else was answered
between the client's last two packets and shortly before the latter
(`State.witnessed`; an address that has just accepted the connection and then
says nothing is its own witness), and only if the tunnel was not silent for
everybody at the time or later: that is what it looks like when the provider's
way abroad is down and sites at home go on working. "Answered" means data for
TCP: connections routed through Proxy0 look direct in conntrack, and the
router's own proxy client accepts them even with everything behind it dead.
Otherwise the address is redirected just the same, but an answer does not
confirm it: the probation runs out after its minute, the direct path gets
another try, and if that fails and the tunnel helps again within 15 minutes of
its last answer, it counts (`State.doubted`). The price: in a house where
nothing else is going on, a blocked site may hang for its two or three seconds
once more when its first connection is gone. The log says when that happens:

    adaptive-route: 1.2.3.4 did answer through the tunnel, but after an outage it would have, too: trying it directly once more

**Measured** on a bench: three network namespaces, a 60 ms round trip, real
xray at both ends, the real classifier, ipset and iptables; the same scenarios
for v0.32.132 and for this change. The bench is not in the repository;
`internal/classifier/judge_test.go` plays the same cases tick by tick.

| | v0.32.132 | now |
|---|---|---|
| healthy sites opened during a 20 s outage, confirmed afterwards (of 25) | 23 | 0 |
| ... with nothing else going on | 24 | 0 |
| ... with sites at home still working | 25 | 0 |
| healthy sites with a connection open through the outage, confirmed afterwards (of 40) | 40 | 0 |
| dead servers confirmed (of 6) | 6, and their /24 with a healthy neighbour | 0 |
| healthy sites confirmed because connections to them were cancelled (of 2) | 2 | 0 |
| handshakes with a healthy QUIC server broken in 45 s | 44 | 0 |
| a blocked site opens after: SYN dropped / reset / request swallowed | 2.2 / 2.4 / 2.8 s | 2.2 / 2.4 / 2.8 s |
| the three passes over 1500 connections, on a PC | 0.59 ms | 0.17 ms |

Kernels from 5.14 on no longer count a repeated SYN in an entry that is still
SYN_SENT ([netfilter: conntrack: do not renew entry stuck in tcp SYN_SENT
state](https://lore.kernel.org/all/20210707161844.20827-3-pablo@netfilter.org/)),
so `silent-syn` could never fire there. The routers' kernels are older and do
count it (227 times in that log); the bench, on 6.8, had to count the SYNs with
a packet socket.

The saved state has a version now. A list judged by the old rules is thrown away
once, together with the ipset (`loadAdaptiveState`): left alone, the wrong
entries would have kept being refreshed for up to a day.

**What it still does not see:**

- The freeze after the first 16 KB or so of an answer. The client has nothing
  more to say then, so nothing looks unanswered. Neither version catches it.
  (The next section does.)
- "The tunnel helps" is not "the direct path does not work". A healthy address
  that did go silent for a moment while others were answered, or one whose port
  80 is dead while its 443 is fine, is confirmed if somebody opens it within
  that minute. That needs a direct attempt by the router itself. (Next section.)
- A confirmed address is not rechecked before its time is up. (Next section.)
- Whether the counters of a direct connection keep moving once the router's
  hardware NAT has taken it over. If they do not, there are fewer witnesses, and
  the line above turns up in the log more often than it should. (On the one
  router looked at they do, see the end of the next section.)

## 2026-12-27 -- one button in the bot

The bot's screen used to have some twenty buttons and a page of text, and did not
say whether the thing was on. It is one switch now, see `🎯 Адаптивная
маршрутизация` in [bot-control-design.md](bot-control-design.md); `Что
перенаправлено` of the sections before is called `Что в туннеле`. On the router:

- `adrt_on` turns L7 SNI on as well (`switchAdaptiveOn`). The direct check of the
  next section is at its best with the name that the client asked for, and sites
  of the operator's own lists are caught past the router's DNS. The capture's rules
  are put in place first: `EnsureNFLOGModule` takes a module that it does not find
  as a file for built in, so only the rules tell whether the firmware can do it. If
  they do not go in, it goes on without the names, and says so. The capture only
  starts with the daemon, hence a restart; names that are on already need none.
- `adrt_off` turns both off and takes the capture's rules away, but does not
  restart the daemon: failover would start over with the primary. The capture
  stays parked, without packets, until the next start.
- Since v0.32.138 it also puts the settings of `⚙️ Дополнительно` back at the
  recommended ones, which are the defaults, and says what they were: whoever
  switches it on should not have to know what else there is to set. The QUIC mode
  and the exclusions are left as they are. `adrt_show` says whether anything
  differs; the bot then offers `↩️ Вернуть рекомендуемые`, which is `adrt_on` once
  more. On a router where it is on already, that does not touch xray, and the
  redirect is left to the daemon's own repair: it may be missing because the
  tunnel is dead.
- Since then `transport adaptive on` and `off` do the same in the CLI, L7 SNI
  included (`SwitchAdaptiveOn` is shared). `transport l7sni` is still there for L7
  SNI alone.

## 2026-12-27 -- the router tries the direct path itself

The section above ends with what the clients' own connections cannot show. For
that the router now makes a connection of its own: `internal/directpath` is the
check, `internal/classifier/check.go` decides who gets one and what follows,
`cmd/keenetic-xray/adaptiveroute_check.go` runs them. It is on by default;
`transport adaptive check off` or a button in the bot switches it off.

**The freeze.** For addresses of most foreign hosting providers, Russian ISPs
let 25 packets through in either direction of a TCP connection and drop the
rest, without a reset. Some host names are exempt. The rule was worked out by
others ([net4people/bbs#490](https://github.com/net4people/bbs/issues/490),
[hyperion-cs/dpi-checkers](https://github.com/hyperion-cs/dpi-checkers)). What we
measured on one provider's line:

- It is the packets that count, not the bytes. Plain HTTP freezes after 27
  outgoing ones, the handshake included, TLS mostly after 23 to 25. A request of
  a hundred bytes is enough to run into it if it goes out in 40 pieces.
- It is a matter of the address, not simply of the hoster: of four sites at
  Hetzner two freeze, of two addresses of CloudFront one.
- The kernel merges small writes while others are on their way
  (`tcp_autocorking`), which spoils the count. Hence a pause of 2 ms between two
  pieces, and `TCP_INFO` for what was really sent and acknowledged.

**Blocking by name** on the same line swallows the TLS hello whole, so that not
even an ACK comes back. Eleven names were tried with a hello of the size that
Chrome sends, at two addresses each: nine are blocked, all of them in this way,
and `tcp-stall` has that within a second. Two other ways are possible, and one
of them turned up once: the answer breaks off after its first packets, and the
connection looks like one with nothing more to say. The other is to drop only
that half of the hello that has the name in it. The other half gets there, and
its ACK reports the gap, which makes it heavier; `silent` now takes that for
what it is.

**The check** is one connection past the tunnel, under the name that the client
had asked for: a TLS hello that fits into one packet, then `HEAD /` in 41
packets, eight at a time.

| verdict | what happened |
|---|---|
| `works` | at least 32 packets got through |
| `frozen` | nothing was acknowledged for 2.5 s, two repeats included; a second connection to the same address was accepted meanwhile, and a repeat sent after that got lost as well |
| `no-answer`, `reset` | the TLS handshake got stuck (while a second connection was accepted), or was reset |
| `no-connect` | not even the attempt to connect was answered |
| `unknown` | anything else: the server hung up early, speaks no TLS that we know, or accepts nothing new either |

That takes well under a second when all is well, three to five when it ran into
something. The second connection and the repeat after it are there for the short
outages: with the line cut for 1.5 to 4 s in the middle of a check, waiting for
silence alone said `frozen` or `no-answer` every time, and this way neither ever
came up.

Three run at a time, never two to one address: several handshakes in parallel
are what some ISPs answer with [a block of its
own](https://gist.github.com/hyperion-cs/8806631ae7c234abcd124e8b6430abde).

**Who gets one**, the most urgent first, and only where the check would take the
same way as the client (the replies in conntrack go to the address that the
router itself would use):

1. Direct connections that have been silent for 2 to 30 seconds after no more
   than 27 replies. First those whose client is still sending or never got an
   answer, then the others by how much they have received. Nothing is redirected
   before the verdict. Most of them are merely idle, and then the site (address,
   port, name) is left alone for 1, 6, 24 hours; for 10 minutes, 1, 6 hours if
   the check could not tell. A site that a client has just got more than 27
   packets from needs no check for an hour.
2. Every address that has just been put on probation. `ClrJudge` waits up to
   15 seconds for the verdict before it confirms one.
3. Confirmed addresses in use: after 30 minutes, then twice per confirmation
   (every 3 hours with the default 6).

**What follows.**

- `frozen` redirects the address and tears down its direct connections.
- A blocked direct path makes a probation last 30 minutes instead of one and
  removes all doubt: the first answer through the tunnel confirms it.
- `works` takes the address out of the redirect. But the check has to have tried
  what the client had complained about: for anything but a SYN without an answer
  and a freeze, that takes the exact name, and a complaint about QUIC is never
  answered that way. And it happens once in 24 hours per address: if the clients
  get into trouble again after that, there is something about their connections
  that ours do not have, and the tunnel has to show whether it helps.
- `no-answer` and `reset` count only under a name that somebody has asked for,
  since a server may well refuse a hello without one. For an address that is not
  redirected yet it has to be the name of that very connection.
- `no-connect` counts only if others were answered while the check still had an
  attempt to connect to make: at the end of an outage they are answered as well,
  but the last attempt has been lost by then.

**The names** come from the L7 capture (`transport l7sni on`, no route lists
needed). Without it the check goes out without a name, and what looks frozen
gets a second try under the first name in the server's certificate, in case it is
an exempt one.

**Compared with the real thing**: 199 sites, tried from a machine behind the
router of the same line. 180 work, 8 freeze, 1 does not answer, 3 are unknown. 7
were reset: names that the provider blocks, and by the time the hello was
repeated the router had redirected the address. Six of the frozen ones hang with
curl as well, at the 9th to 11th of 32 small requests over one connection, and
all the working ones tried that way answer all 32. Whatever could be checked in
another way turned out right.

**Measured** on the bench of the section above, with the freeze and the ways of
blocking by name added to its provider. All 84 sites are opened in the same
second, so the checks queue up; the client gives up on a page after 10 seconds
and reloads it a second later. Twelve runs of this version, four of v0.32.133,
and two of each with an outage.

| | v0.32.133 | now |
|---|---|---|
| a page that freezes (3) | never opens | 22 s, the second reload |
| the same at an address that also has an exempt name (3) | never opens | 11 s, the first reload; once the second |
| an upload that freezes (1) | 11 s | 11 s |
| the hello is acknowledged, the answer never comes (2) | never opens | 11 s, one time in four 22 s |
| all is cut off right after the answer to the hello (2) | 11 s, one time in four 22 or 33 s | 11 s, one time in five 21 to 43 s |
| only the half of the hello with the name in it is dropped (2) | 22 s | 2.6 s |
| a reset in answer to the hello; the SYN dropped (1, 2) | 1.5 s, 2.4 s | 1.5 s, 2.4 s |
| healthy sites in the tunnel at the end: with an exempt name (4), idle ones (60) | 0 | 0 |
| ... that were out of order for their first seconds (4) | 4 | 0, five times 1 |
| ... 58 s after a 20 s outage (80) | 62, 64 | 0, 0 |
| a look at 1500 connections, on a PC | 1.41 ms, 1.12 MB of garbage | 1.33 ms, 0.83 MB |

Those that stayed had been tried while they were still out of order, and get
their next check after half an hour. A run comes to some 75 checks of 1.2 s
each. With the capture off, the results are the same but for the hello that is
acknowledged and never answered: that site stays closed.

**On a real router** (aarch64, KeeneticOS 5.2, the capture on), 2026-12-27, as a
separate program next to the running v0.32.133:

- 65 addresses that v0.32.133 had confirmed, tried directly: 22 freeze, after
  packet 18 to 27; 10 do not accept a connection; 4 swallow the hello; 14 work;
  15 cannot be told without a name, most of them because the server refuses a
  hello that has none.
- 15 minutes of deciding what to do, without doing it: 12 checks, of 0.5 to 0.8 s
  when all was well. Eleven were for connections that had fallen silent, ten of
  them merely idle. The eleventh was frozen, after 22 replies, and the check had that
  in 2.8 s; v0.32.133 had that same address on probation three times that day and
  let it go again every time, twice because it could not rule out an outage. The
  twelfth cleared an address that had not answered two SYNs; v0.32.133 confirmed
  it for 6 hours.
- The counters of connections that the system's NAT acceleration has taken over
  (`[FASTNAT]` in conntrack) moved every second during a download.
- A look at 700 connections takes 35 to 40 ms of processor time, more than half
  of it for the kernel to print the table. Choosing what to check adds 0.5 ms.

**What it still does not see:**

- The first load of a frozen page hangs until the user reloads. The verdict
  takes some five seconds, and the connection is beyond saving by then.
- With the capture off: a hello that is acknowledged and never answered.
- A path that treats the router differently from the devices behind it.
- Whether an address that was confirmed before the daemon was restarted still
  needs the tunnel. What was checked is not saved with the rest, so such an
  address simply keeps its term.
- Whether the counters look like this on every router, mipsel ones above all. If
  hardware NAT keeps them from moving, a long download seems to fall silent
  after a few packets. The check then finds that the site works, at the price of
  one connection.

## 2026-12-28 -- the first unanswered SYN is enough

A client repeats its SYN after 1, 3 and 7 seconds (Linux since 6.5 after 1, 2, 3
and 4), and only the one that follows the redirect goes into the tunnel. Waiting
for the second SYN to stay without an answer meant that the third one got through
at best, two or three seconds into the connection. Now that the router can check
the direct path itself, a doubtful address is given back within a second or so,
and it pays to act on the first SYN already (`first-syn` in the log).

**Is one SYN enough?** 40 minutes of the SYNs and their answers on the LAN side
of a real router (aarch64, KeeneticOS 5.2): 1300 new connections to ports 80 and
443, 362 of them to foreign addresses that were not in the redirect set. 109 of
those were answered in under a millisecond, too soon for anything but the router
itself, which sends some names through its own proxy interface. The others:

| | |
|---|---|
| answered within 5, 50, 100, 200 ms | 89, 200, 239, 250 |
| the slowest answer | 254 ms |
| never answered | 2 |
| the second SYN, after the first (12 seen) | 1.00 to 1.06 s |

So the rule is: one SYN, no answer for 0.4 s. The loop looks twice a second,
hence the address is in the redirect set 0.5 to 1 s after the SYN, just before
the second one.

**What keeps it honest.** One lost packet looks the same, so:

- It applies only where the check of the section above can be made: the checks
  are on, and the connection leaves the way that the router's own would.
- An answer through the tunnel never confirms such an address by itself. The
  check has to say that the direct path is blocked.
- `works` gives the address back every time, not just once in 24 hours.
- Three mistakes in a row within an hour, and it takes two SYNs again for 10
  minutes, then for 1 and 6 hours. One hit starts the count anew.
- No more than 30 addresses at once, then one more every 2 seconds. Some programs
  call on dozens of servers at the same time and use the first that answers; the
  rest of those wait for their second SYN.
- Connections that were there when the daemon started, or that turned up while
  the loop was held up, may be of any age, and need two SYNs.

**Measured** on the bench of the sections above, two runs of each version. Its
clients are Linux 6.8, so for most devices it would be 3.4 s before:

| | v0.32.137 | now |
|---|---|---|
| a page whose provider drops the SYN (2) | 2.4 s | 1.4 s |
| healthy sites in the tunnel at the end (60) | 0 | 0 |
| ... that were out of order for their first 9 s (4) | 0 | 1 |
| a look at 84 sites' connections | 1.1 ms | 1.1 to 1.2 ms |

The one that stayed had been checked while it really was out of order, and gets
its next check after half an hour, as before; which of the four it hits, if any,
is a matter of a second or so.

On the router, 33 minutes of deciding without doing: the rule fired once, for a
server that did not answer on port 80 at all. The check said the same
(`no-connect`), the tunnel did not help either, and the address was out again
after 9 seconds.

## 2026-12-28 -- the memory for sites

What the provider blocks is a site, and what the redirect set holds are
addresses. A site that has moved, or that answers with another of its many
addresses, had to prove itself all over again, each time with somebody waiting.
On a real router, one day brought 81 blocked addresses, 45 of them with a name,
under 33 names. So the router now remembers names as well (`known-name` in the
log, `internal/classifier/names.go`).

**Learning.** The site of an address that has just been confirmed is remembered,
if there is no doubt which one that is: 512 names, exact ones, for a week since
they were last found blocked, or for as long as a confirmed address if the
checks are off. Three checks in a row that find the site working, and it is
forgotten. Sites on a list that leads elsewhere are never remembered.

**Where the names come from:** the DNS answers on their way to the clients
(`internal/dnswatch`), and the first packets of connections, if the L7 capture
is on. The first of the two is a packet socket on the LAN bridge with a filter
in the kernel. It has to be one for all protocols: a socket for IPv4 alone is
not shown what the router itself sends, and most answers come from there. The
price is that the kernel copies the header of every packet that leaves through
the bridge before the filter sees it: 250 ns on a virtual x86 machine (2489
against 2234 ns for sending 1400 bytes over a veth pair, medians of seven). What
comes in costs nothing that could be measured. The CPU time of the daemon is the
same as before.

**Using them.** Once a client is told an address of such a site, every address
in that answer goes into the redirect set for half an hour. Nothing is claimed
about them yet. The first connection to one starts a probation like any other,
with the check of the direct path under that name first, so an address that
works is given back. Connections that were quicker than that are torn down as
soon as they get stuck, or right away if the L7 capture sees the name in them.

**Is there enough time?** 40 minutes on a real router (aarch64, KeeneticOS 5.2):
4173 answers over IPv4, none over IPv6; 1222 of 1300 new connections to ports 80
and 443 went to an address that an answer had named.

| from the answer to the SYN | |
|---|---|
| under 1 ms | 5.5 % |
| under 2 ms | 13 % |
| under 10 ms | 20.5 % |
| half of them | over 450 ms |

The `ipset` tool takes 1 to 2.5 ms to start, so the daemon talks to the kernel
itself (`ipset_linux.go`), with the tool as the fallback. On the bench it takes
0.1 to 0.2 ms from the answer to the address being in the set. How long it takes
on a router has not been measured.

**Measured** on the bench: sites that move to another address before each visit,
six visits each. Three are blocked in one way each, one is healthy. Seconds
until the page is there, for the first visit and for the other five:

| | first | without the memory | with it |
|---|---|---|---|
| the SYN is dropped | 1.4 | 1.4 | 0.4 |
| the hello is dropped | 2.3 | 2.3 to 3.4 | 0.4 |
| the download freezes | 11.4 | 11.4 | 0.4 |
| healthy, all of it directly | 0.4 | 0.4 | 0.4 |

It makes no difference whether the L7 capture is on. The home network has a
delay of 0.5 or 1 ms there. With none, the SYN is on its way 0.2 to 0.3 ms after
the answer and wins one time in three (16 of 45); the visit then takes 0.4 to
1.6 s with the capture on, and as long as without the memory with it off.

**What it still does not see:**

- Clients that ask a DNS server of their own over TLS or HTTPS. Only the L7
  capture helps there, and it takes one lost packet.
- Sites that hide their name (ECH) from the capture, for the same clients.
- Other names of the same site: `cdn.example.com` is not `example.com`.
- Healthy sites that share an address with a blocked one go into the tunnel
  along with it, as they always have. Never-route entries can be sites now, but
  what counts in the end is still the address.
