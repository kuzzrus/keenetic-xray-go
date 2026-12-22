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
v26.11.9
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

- at install: `curl … | sh -s -- --xray-core-tag=vX.Y.Z`
- later, over SSH: `keenetic-xray internal ensure-xray-core --tag=vX.Y.Z`
- from the bot: `🧩 Ядро xray` on the router card, or `/update_core
  <router> vX.Y.Z`

`v26.9.9`, `v26.9.30`, `v26.10.21`, `v26.10.31` and `v26.11.9` are built
with the AmneziaWG patch (`xraycore.AWGConfirmedTags`, mirrored by
`AWG_CONFIRMED_TAGS` in the build workflow; see
`docs/HANDOFF-amneziawg.md`), so the default carries it; the older
`v26.3.27` is plain upstream.

The choice is stored in `config.json` as `xray_core_tag`, so a package
self-update keeps it. `--tag=stable` (or the bot's *Стабильное* button)
clears it back to the default pin. Both tags must have a published
`xray-core/<tag>` release before they're referenced, or the fetch 404s
(the running core is left untouched — `ensure-xray-core` smoke-tests the
download in a temp file before swapping it in).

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
send an older agent onto such a core).

## Building

The `Xray-core build` GitHub Actions workflow (`workflow_dispatch`,
input: the tag — run it once per tag you want available, default or
opt-in) checks out `XTLS/Xray-core` at that tag and, per arch
(`arm64`, `mipsle` softfloat):

```
CGO_ENABLED=0 GOOS=linux GOARCH=<arch> GOMIPS=<gomips> GOFLAGS=-trimpath \
  go build -ldflags "-s -w -buildid=" -o xray ./main
upx -9 [--lzma]   # --lzma for arm64; NRV for mipsle (UPX LZMA doesn't cover mips ELF)
```

and uploads to a release tagged `xray-core/<tag>`:

| asset | what |
|---|---|
| `xray-<tag>-linux-<arch>` | UPX-packed, runs directly (decompresses into memory at `exec`) |
| `xray-<tag>-linux-<arch>.xz` | plain `xz` of the unpacked binary — fallback if the UPX build won't `exec` on a given router |
| `xray-<tag>-linux-<arch>.sha256` | checksums for both |
| `xray-<tag>-linux-<arch>.provenance.txt` | tag, commit, build flags, Go version, UPX version, sizes, both sha256s |

## The lite flavor

For a router with little flash or RAM there is a second build of the same
tag: the upstream source plus our AmneziaWG patch, **cut down to what
keenetic-xray uses**. Measured on `v26.11.9` (CGO off, stripped):
mipsle 34.7 → 27.7 MB, arm64 30.1 → 23.9 MB unpacked (−20 %); the UPX
sizes follow (~10.7 → ~8.6 MB and ~7.3 → ~5.9 MB). An unpacked UPX binary
sits in RAM whole, so the saving is RAM as much as flash.

What stays is exactly what `internal/config/xray.go` can emit: inbounds
socks, http, dokodemo-door, wireguard, tun; outbounds vless (tcp, ws,
grpc, xhttp over none, tls, reality; Vision), wireguard (AmneziaWG),
socks, freedom, blackhole. What goes: VMess, Trojan, Shadowsocks,
Hysteria, Masque, mKCP, HTTPUpgrade, XDrive, finalmask, xray's own DNS,
routing, API, stats, metrics, observatory, geodata and FakeDNS, the
`x25519`/`uuid`/`api`/… commands and TOML/YAML configs. Our code only ever
runs `xray version`, `xray run -c` and `xray run -test -c`, so nothing it
does is affected. The full list, with the reason for every cut, is the
table in `cmd/xray-slim/plan.go`.

It is **opt-in**; the full core stays the default. A router takes it with
`install.sh --lite`, `keenetic-xray internal ensure-xray-core --flavor=lite`
or the bot's `🧩 Ядро xray` → `🪶 Облегчённое` (`--flavor=auto|full` and
`🧱 Полное` go back); the choice is stored as `config.xray_core_flavor`
and survives self-updates. `xray version` of a lite core prints
`lite-<upstream commit>` where a full one prints the bare commit, which is
how the agent tells them apart (`xraycore.FlavorOf`).

### Building it

The `Xray-core lite build` workflow (`workflow_dispatch`, input: the tag;
AmneziaWG-confirmed tags only, since a lite core always carries the patch)
runs `build-lite.sh prepare` (our patch, then `cmd/xray-slim`, then
goimports) and `build-lite.sh build` per arch, **refuses to publish unless
every config our generator emits passes `xray run -test` on the result**
(`TestGeneratedConfigsPassCoreTest`, native on amd64 and again under QEMU
for arm64 and mipsle), packs it like the regular core and uploads to a
release tagged **`xray-core-lite/<tag>`** — a series of its own, so the
`xray-core/<tag>` releases and the tag listing built from them are
untouched. Same four assets per arch as above.

The plan is written against one upstream layout (`planTag` in
`cmd/xray-slim/plan.go`, kept equal to `version` by a test). When the pin
moves to a new tag: the `Xray-core lite check` workflow (it runs on the
pull requests that touch this directory) cuts the new tag and reports
every needle that no longer matches; adapt the table, bump `planTag`, run
the publish workflow for the tag. It is the same chore as re-deriving the
AmneziaWG patch, and it fails loudly rather than shipping a core nobody
tested.

### Known upstream failure: WireGuard on 32-bit

Found by this check (2026-12-16): Xray-core **v26.11.9's own `wireguard`
outbound crashes while the instance is built on 32-bit platforms**
(`runtime: unexpected return pc for runtime.sigpanic`, a jump into the heap).
It is upstream's: an UNPATCHED v26.11.9 built for linux/386 with a plain
`wireguard` outbound crashes the same way, natively, and so does the published
full `xray-core/v26.11.9` for mipsle under QEMU — it is not the AmneziaWG
patch, not the lite cut and not the emulator. In practice an AmneziaWG
profile cannot start on a 32-bit (mipsle) router with this core; arm64 is
fine. The lite QEMU check therefore skips the `amneziawg` shape on mipsle
(`KEENETIC_XRAY_CORE_SKIP`, reported as skipped by the test) — a lite core is
no worse than the full one. Not yet checked: the WireGuard *inbound* of the
WG transport on mipsle (`run -test` builds it lazily, so it passed).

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
core is bigger still): the staging directory has no room either; or **xray is
running from the old core**, which keeps the file's space until it exits and
cannot be overwritten (ETXTBSY). The package upgrade is the case that works
by itself — `prerm` stops the daemon before `postinst` runs
`ensure-xray-core` — and the bot's `/update_core` stops the daemon, replaces
the core and starts it again in a detached shell
(`/tmp/keenetic-xray-core-swap.log`). `install.sh` keeps the downloaded `.ipk`
in `/tmp` instead of `/opt` when `/opt` has under 40 MB free.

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
