# Vendored Xray-core

`.ipk` installs list `xray-core` from the Entware feed as a dependency,
but that feed doesn't always carry a current `xray-core` for both router
architectures, and on a small internal-flash `/opt` its download + unpack
can be too large. So the installer can instead fetch a size-optimised
`xray` binary built from a pinned upstream tag and published to this
repo's releases.

## The pin, and the opt-in

`version` in this directory holds the **default** XTLS/Xray-core tag the
installer fetches — currently:

```
v26.12.22
```

It's upstream's latest non-prerelease release at the time of writing, and
it must match `xraycore.DefaultTag` (a test enforces this). Bump it
together with a `keenetic-xray` release, and run the build (below) for the
new tag **first**: a router that updates fetches `xray-core/<tag>` on its
next `ensure-xray-core`, and a release that is not there yet 404s.

A **second**, newer tag can be built and offered as an explicit opt-in
without becoming the default — `xraycore.PrereleaseTag` (currently empty:
the default is already upstream's latest, and the bot also offers the
newest mirrored tag live when one is newer than the default). A router
runs such a tag, or an older one, only if asked:

- at install: `curl … | sh -s -- --xray-core-tag=vX.Y.Z`, or in the setup
  wizard, which offers the previous default
- later, over SSH: `keenetic-xray internal ensure-xray-core --tag=vX.Y.Z`
- from the bot: `🧩 Ядро xray` on the router card, or `/update_core
  <router> vX.Y.Z`

The **previous default**, `xraycore.PreviousTag` (`v26.11.9`), stays
published, full and lite, for a server or a link the new default does not get
along with. When the pin moves on, the old value becomes `PreviousTag`; its
releases are never deleted.

`v26.9.9`, `v26.9.30`, `v26.10.21`, `v26.10.31`, `v26.11.9` and `v26.12.22`
are built with the AmneziaWG patch (`xraycore.AWGConfirmedTags`, mirrored by
`AWG_CONFIRMED_TAGS` in the build workflow; see
`docs/HANDOFF-amneziawg.md`), so the default carries it; the older
`v26.3.27` is plain upstream.

The choice is stored in `config.json` as `xray_core_tag`, so a package
self-update keeps it. `--tag=stable` (or the bot's *Стабильное* button)
clears it back to the default pin. Both tags must have a published
`xray-core/<tag>` release before they're referenced, or the fetch 404s
(the running core is left untouched — `ensure-xray-core` smoke-tests the
download in a temp file before swapping it in).

## Publishing a tag over

Now and then a build changes while the upstream tag does not: a repair of ours,
another way to build it. The release of the tag is then published over. A router
that has the tag and the flavor does not fetch its core again, and `xray version`
says the same of both builds, so the old ones go into a list by their sha256,
`superseded` in `internal/xraycore/superseded.go`: packed and unpacked, as their
`.provenance.txt` has them. On the next package update `xraycore.Ensure` replaces
a core that is in there; when the new one cannot be had, the old one stays. Any
other build of that version is left alone.

1. The change, and the sums of the builds that are published now: merged.
2. The workflow. `check-superseded.sh` stops it if one of those sums is missing.
3. A release of keenetic-xray: a router looks at its core when it updates.

`v26.12.22` was published over twice. Superlite on 2026-12-24, for the wireguard
inbound: that first build is known by its marker (`xraycore.FirstSuperlite`),
since the bot has to tell it apart as well. And all of them on 2026-12-27, for the
32 MB under "Routers with little RAM"; until `v0.32.139` they reached only new
installs, the routers with under 180 MB of RAM and whoever changed the flavor.

## A core has to accept our config

Upstream drops config formats between releases, and a core that refuses the
config the daemon writes means no tunnel. So the downloaded core is also run
with `-test` on that config, one per active slot, before it replaces anything
(`xraycore.Options.Accepts`, `failover.CoreAccepts`). A core that refuses it
while the installed one accepts it is not installed.

`v26.12.22` is the case that prompted this: it removed the nested outbound
settings (`vnext`, `servers`), which is what keenetic-xray wrote up to
v0.32.122. Later versions write the flat form, read by every core since
v25.10.15 — the oldest core they work with. Agents up to v0.32.122 have no
such check, and the bot offers whatever tag is published here, therefore:
**publish `xray-core/v26.12.22` or later only after keenetic-xray v0.32.123 is
released**, and update the control server first (from v0.32.123 on it does not
send an older agent onto such a core). Then the rest in this order: the full
core, both small ones, and only after all three are up the keenetic-xray
release whose `DefaultTag` names them.

## Building

The `Xray-core build` GitHub Actions workflow (`workflow_dispatch`,
input: the tag — run it once per tag you want available, default or
opt-in) checks out `XTLS/Xray-core` at that tag and, per arch
(`arm64`, `mipsle` softfloat):

```
overlay=$(sh packaging/go-overlay.sh make <empty dir>)   # see "Routers with little RAM"
CGO_ENABLED=0 GOOS=linux GOARCH=<arch> GOMIPS=<gomips> GOFLAGS=-trimpath \
  go build -overlay "$overlay" -ldflags "-s -w -buildid=" -o xray ./main
sh packaging/go-overlay.sh check xray
upx -9 [--lzma]   # --lzma for arm64; NRV for mipsle, where LZMA takes seconds longer to start
```

and uploads to a release tagged `xray-core/<tag>`:

| asset | what |
|---|---|
| `xray-<tag>-linux-<arch>` | UPX-packed, runs directly (decompresses into memory at `exec`) |
| `xray-<tag>-linux-<arch>.gz` | the unpacked binary, which is what a router with 128 MB of RAM installs |
| `xray-<tag>-linux-<arch>.xz` | plain `xz` of the same — fallback if the UPX build won't `exec` on a given router |
| `xray-<tag>-linux-<arch>.sha256` | checksums for all three |
| `xray-<tag>-linux-<arch>.provenance.txt` | tag, commit, build flags, Go version, UPX version, sizes, both sha256s |

## Three flavors

For a router with little flash or RAM there are two more builds of the same
tag: the upstream source plus our AmneziaWG patch, **cut down** by
`cmd/xray-slim`. Bytes for `v26.12.22` (CGO off, stripped):

| | arm64 | mipsle | arm64, UPX | mipsle, UPX |
|---|---|---|---|---|
| full | 31.2 MB | 36.0 MB | 7.6 MB | 11.0 MB |
| lite | 18.0 MB | 20.8 MB | 4.6 MB | 6.7 MB |
| superlite | 13.8 MB | 16.0 MB | 3.6 MB | 5.2 MB |

The packed file is what lies on the flash. An unpacked UPX binary sits in RAM
whole, so the first two columns are what a running core costs before it does
anything: lite saves about 42 % of it, superlite about 56 %.

**Lite** keeps exactly what `internal/config/xray.go` can emit: inbounds
socks, http, dokodemo-door, wireguard, tun; outbounds vless (tcp, ws, grpc,
xhttp over none, tls, reality; Vision), wireguard (AmneziaWG), socks,
freedom, blackhole. What goes: VMess, Trojan, Shadowsocks, Hysteria, Masque,
mKCP, HTTPUpgrade, XDrive, finalmask, xray's own DNS, routing, API, stats,
metrics, observatory, geodata and FakeDNS, the `x25519`/`uuid`/`api`/…
commands and TOML/YAML configs. Our code only ever runs `xray version`,
`xray run -c` and `xray run -test -c`, so nothing it does is affected.

**Superlite** (from `v26.12.22` on) keeps VLESS over TCP and over XHTTP on
HTTP/1.1 and HTTP/2, with none, tls or reality, Vision and VLESS encryption;
the socks, http and dokodemo-door inbounds (`Proxy0`, the adaptive redirect)
and the wireguard one (the in-router WireGuard transport); the socks outbound,
so a Naive profile runs on it too. What it does not have, and refuses in a
config: AmneziaWG profiles, the TUN transport, gRPC, WebSocket, XHTTP over
HTTP/3 — and looking an ECH config up in DNS. `config.Profile.SuperliteLacks`
is that list in code.

The full tables, with the reason for every cut, are `cmd/xray-slim/lite.go`
and `superlite.go`. About a third of what lite saves is one finding: once
`text/template` is reachable, the Go linker has to keep every exported method
of every type in the program. Two things pulled it in, xray's help printer and
grpc's tracing; the first is replaced by a plain one, the second goes with the
`grpcnotrace` build tag, and `build-lite.sh` looks into the finished binary
for it.

Both are **opt-in**; the full core stays the default. A router takes one with
`keenetic-xray internal ensure-xray-core --flavor=lite|superlite`,
`install.sh --lite|--superlite`, the setup wizard or the bot's `🧩 Ядро xray`
(`--flavor=auto|full` and `🧱 Полное` go back); the choice is stored as
`config.xray_core_flavor` and survives self-updates. `xray version` of a small
core prints `lite-<upstream commit>` or `superlite-<upstream commit>.<revision>`
where a full one prints the bare commit, which is how the agent tells them apart
(`xraycore.FlavorOf`).

The revision goes up when superlite gains or loses something without a new
upstream tag (see "Publishing a tag over"): `v26.12.22` first came without the
wireguard inbound and without a revision.

### Building them

```
sh build-lite.sh prepare <lite|superlite> <xray-core checkout> <tag>
sh build-lite.sh build   <lite|superlite> <xray-core checkout> <goarch> <out>
```

`prepare` applies our patch, then the cuts, then goimports. The checkout has to
be fresh and with LF line endings (on Windows: `git clone -c
core.autocrlf=false`).

The `Xray-core lite build` workflow (`workflow_dispatch`, input: the tag;
AmneziaWG-confirmed tags only, since a lite core always carries the patch) does
that for both flavors and packs them like the regular core. **Nothing is
published unless both pass**, natively on amd64 and again under QEMU with the
packed arm64 and mipsle binaries themselves:

- every config our generator emits is accepted by `xray run -test`
  (`TestGeneratedConfigsPassCoreTest`), and what superlite lacks is refused;
- every one of them carries traffic both ways through a full core as the
  server (`TestGeneratedConfigsCarryTraffic`);
- AmneziaWG talks to the reference implementation, and a WireGuard peer gets
  its traffic through the `wireguard` inbound (`awgloop`; superlite has the
  inbound only).

Both are built and checked every time; the `publish` input can limit what is
uploaded to one of them, for a change that does not concern the other.

The releases are tagged **`xray-core-lite/<tag>`** and
**`xray-core-superlite/<tag>`** — series of their own, so the
`xray-core/<tag>` releases and the tag listing built from them are untouched.
Same five assets per arch as above.

The plans are written against one upstream layout (`planTag` in
`cmd/xray-slim/plan.go`, kept equal to `version` by a test). When the pin
moves to a new tag: the `Xray-core lite check` workflow (it runs on the
pull requests that touch this directory, and checks the full core as well)
cuts the new tag and reports every needle that no longer matches; adapt the
tables, bump `planTag`, run the publish workflow for the tag. It is the same
chore as re-deriving the AmneziaWG patch, and it fails loudly rather than
shipping a core nobody tested.

Not covered by CI, checked by hand for `v26.12.22` (in network namespaces, on a
real kernel): traffic through the `tun` inbound, on every flavor that has it,
arm64 and mipsle under QEMU included; and through `dokodemo-door` behind an
iptables REDIRECT, on amd64 and 386 only, because QEMU's user mode does not
know `SO_ORIGINAL_DST`.

### WireGuard on 32-bit: an upstream crash, repaired in our patch

Xray's `wireguard` outbound crashes while it is built on every 32-bit
platform, in `v26.11.9` and still in `v26.12.22`
(`runtime: unexpected return pc for runtime.sigpanic`): `KernelTunSupported`
(`proxy/wireguard/tun_linux.go`) asks the kernel for its capabilities with
`unix.Capget` in the version-3 format, whose answer is two structs, and hands
it room for one. The kernel writes the second over the stack. On 64-bit
platforms the bytes behind happen not to matter.

`amneziawg-v26.12.22.patch` gives it both. The published `v26.11.9` does not
have the repair: an AmneziaWG profile cannot start with it on a mipsle router
(arm64 is fine). Checked for `v26.12.22` on linux/386 natively and with the
packed mipsle build under QEMU as an unprivileged user — not on a router yet.
As root xray prefers a kernel TUN device, and that path cannot be tried in
QEMU's user mode on mipsle: wireguard-go reads the interface index from an
unaligned address there, which a real MIPS kernel fixes up and the emulator
answers with SIGBUS.

## Routers with little flash

`ensure-xray-core` normally writes the new core next to the old one and
renames it over, which needs room for both on flash at once. When the flash
around the core has less than the download plus 2 MB free (a router with
~22 MB: agent and core already take ~14), `xraycore.installTight` does it
the other way: the download is staged in `os.TempDir()` (RAM), checksummed and
smoke-tested there, the old core is copied to RAM when there is room for a
copy, removed, and the new one written into the space it frees — read back
against its sha256, smoke-tested again, renamed into place; a failed write
puts the old core back. Three limits are reported rather than worked around
(`xraycore.FlashTightError`, and `opkg` is never the fallback for it, its
core is bigger still): the new core does not fit even in place of the old one
(`TooBig`, said before anything is downloaded or stopped); the staging directory
has no room either; or **xray is running from the old core**, which keeps the
file's space until it exits and cannot be overwritten (ETXTBSY). The package
upgrade is the case that works by itself — `prerm` stops the daemon before
`postinst` runs `ensure-xray-core` — and the bot's `/update_core` stops the
daemon, replaces the core and starts it again in a detached shell
(`/tmp/keenetic-xray-core-swap.log`). The watchdog leaves the daemon alone for as
long as that shell runs, and the old core is removed only after another look at
whether xray is running from it: one started in the middle of a swap used to
leave the router without either core. `install.sh` keeps the downloaded `.ipk` in
`/tmp` instead of `/opt` when `/opt` has under 40 MB free.

A router that has no core and has named no flavor goes down from full to lite to
superlite (`Options.Smaller`, `botcontrol.SmallerFlavors`) until one leaves 2 MB
free; the last of them may leave less. The step is not stored as a choice, and a
small core stays small on updates anyway.

## Routers with little RAM

A Viva KN-1910 (mipsel, 128 MB of RAM, about 45 of them to be had) could start none
of the cores, and keenetic-xray itself only sometimes: `Segmentation fault`, before
the first instruction (2026-12-27). Two things ask for more memory than there is.

**A block of zeros nobody uses.** Since Go 1.26 every program that does TLS has a
32 MiB array in it, a buffer for the entropy source of the FIPS 140-3 mode. The kernel
sets it aside when the program is started, in one piece, and kills the program when it
cannot. `packaging/go-overlay.sh` builds with the array allocated on first use
instead, and its `check` fails the build of a program that has such a block again.
Entware's core has it.

**UPX.** The unpacker writes all of the program into memory, where it stays, and
asks for as much again to do it. So below 180 MB of RAM (`internal/meminfo`) a core
goes in unpacked, from the `.gz`, and an installed packed one of the right version is
replaced. What it takes at its start, and on a flash with UBIFS, MB:

| mipsle | packed: RAM | unpacked: RAM | packed: flash | unpacked: flash |
|---|---|---|---|---|
| full | 35 | 1.2 | 11.0 | 14.6 |
| lite | 20 | 1.1 | 6.7 | 8.7 |
| superlite | 16 | 1.1 | 5.2 | 6.6 |

With the array it was 32 MB of RAM more in each case. With nothing to do an
unpacked core has 2 MB of its own; the rest is pages of the file, which the kernel
can drop. `fetchCore` tries the flavors unpacked first, then the smallest packed, and
takes the packed one of a release that has no `.gz`. `opkg`'s core is not a fallback
there.

Under load it is XHTTP that takes memory: since `v26.12.22` xray announces what
Chromium does, 15 MB per connection and 6 per stream, and where the processor is the
bottleneck that fills up. Two dozen downloads at once made the core grow to 76 MB, and
it was killed. On such a router the config therefore has `h2Params` (4 MB per
connection, 512 kB per stream; `config.smallH2Params`) and xray runs with
`GOMEMLIMIT=24MiB` (`coreEnv`). With both, 60 downloads at once left 17 MB available
or more, whichever flavor it was. Measured on an emulated mipsel router with a 4.9 kernel
and real Entware, 45 MB to be had; not on a Viva yet.

## Trust

The binary is third-party (XTLS/Xray-core, MPL-2.0); this repo only
rebuilds and re-hosts it. `-trimpath -buildid=` plus the pinned source
and Go version make the build close to reproducible; the provenance file
records everything needed to check it. The installer verifies the
downloaded asset against its published sha256 before use, and falls back
to `opkg install xray-core` if the asset can't be fetched or verified.

## License

Xray-core is MPL-2.0: <https://github.com/XTLS/Xray-core/blob/main/LICENSE>.
Redistribution of the compiled binary is permitted; the source is the
upstream repo at the pinned tag.
