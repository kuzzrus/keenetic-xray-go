# Selective routing (`routes`)

By default this project sends **all** proxied traffic through one VLESS
tunnel and leaves *which* traffic is proxied to Keenetic (assign devices
or a policy to `Proxy0`). The `routes` feature is the narrower, more
common want: **only these domains/subnets go through the tunnel, the rest
stays direct.**

## How it works

It drives Keenetic's own **DNS-based routes** (KeeneticOS 5.0+, finalised
in 5.0.4). Each named list becomes, on the router:

```
object-group fqdn keenetic-xray-<name>
    include youtube.com
    include 1.2.3.0/24
!
dns-proxy
    route object-group keenetic-xray-<name> Proxy0 auto [reject]
!
```

Keenetic watches DNS answers for the listed domains, collects their IPs,
and routes matching connections into `Proxy0` — which this project has
already pointed at the local Xray SOCKS inbound. `internal/keenetic`
(`ApplyRoutes` / `ShowRoutes` / `ClearRoutes`) reconciles the whole set
idempotently: it diffs the desired lists against what's on the router and
issues only the delta, then `system configuration save` once.

Lists live in `config.json` (`routing.lists[]`) and are re-applied when
the daemon starts, so a firmware event or config reset self-heals.

## Safety: your own lists are untouched

Every object-group and route this project creates is prefixed
`keenetic-xray-`. `ApplyRoutes`, `ClearRoutes`, the running-config
parser, and the package-purge cleanup **only ever read or write names
with that prefix**. Lists you built by hand in the Keenetic web UI
(`youtube`, `telegram`, `domain-list0`, …) are never read, changed, or
deleted. It's fine for a `keenetic-xray-*` list to overlap them — both
just route to `Proxy0`.

## Router requirements (Keenetic's, not ours)

DNS-based routes only work when:

1. **The router is the client's DNS server.** Keenetic populates each
   list's IP set by snooping DNS answers. A device using DoH/DoT or a
   hard-coded public resolver (`8.8.8.8`) bypasses that — its domains
   won't route.
2. **The client is on the default connection policy** (Приоритеты
   подключений).
3. **Warm-up.** The first connection to a domain may go direct until the
   router has seen a DNS answer for it. Subsequent connections route.
   Also: a connection *already open* to an IP when you add/change a list
   keeps its original route until it closes — netfilter caches the route
   decision per flow. If the `conntrack` CLI is installed
   (`opkg install conntrack` — Entware packages it as `conntrack`, not
   `conntrack-tools`), the tool clears the conntrack entries for the IPs
   currently resolved in the affected object-groups after any list change
   (`conntrack -D -d <ip>`, IPv6 addresses with `-f ipv6`; the set comes
   from `show object-group fqdn`), so those flows re-evaluate on their
   next packet and move onto the new route; unrelated connections keep
   their NAT state. If it can't enumerate a useful IP set (the read
   fails, nothing resolved yet, a subnet among the entries, or too many)
   it falls back to a full `conntrack -F`. Without the package, stale
   flows just age out.

`*` wildcards aren't allowed; a domain automatically covers its
subdomains. KeeneticOS also follows CNAME chains: a group lists runtime
entries such as `a132.dscb.akamai.net` (parent `akamai.net`), names
clients only ever reach as the CNAME target of some other site. So a CDN
zone in a list (`akamaiedge.net`, `edgekey.net`, `cloudflare.net`, …)
routes every site served through that CDN, not just the CDN's own
domains. IDN must be entered in punycode (`xn--…`). IPv6 isn't
supported in this version.

## Commands

CLI:

```
keenetic-xray routes new youtube youtube.com googlevideo.com ytimg.com
keenetic-xray routes add youtube 1.2.3.0/24
keenetic-xray routes set youtube --iface=Wireguard4   # send this list out a different interface
keenetic-xray routes set youtube --exclusive          # drop, don't leak direct, if the tunnel is down
keenetic-xray routes disable youtube                  # keep the list, stop routing it
keenetic-xray routes show youtube                     # config vs what's live on the router
keenetic-xray routes scan habr.com                    # which other hosts its page needs, and which of them need the tunnel
keenetic-xray routes scan habr.com --add youtube      # ...and add the recommended ones to that list
keenetic-xray routes scan voip.example.com --add calls --ip   # ...and the addresses to the list "calls-ip"
keenetic-xray routes rm youtube
```

Bot: `📍 Маршруты` on a router card (add / remove entries, on/off,
`🎯 Интерфейс`, delete, show), or
`/routes <router> {list|show|new|add|del|rm|on|off|iface <name> <ProxyN|WireguardN>}`.

## Finding the other domains a site needs (`routes scan`)

A blocked site added by its own name often opens without its pictures
or its login: the page loads those from other domains -- an image
store, an auth host, a script CDN -- that are blocked too and are in no
list. `routes scan <domain>` finds them.

It reads the domain's page **through the tunnel** (the name is resolved
at the far end, so a DNS block does not matter), collects the hosts the
page points at, and opens each one **both directly and through the
tunnel**. The ones that fail directly but work through the tunnel are
the ones the page needs routed. Where a host was found decides how much
it is trusted:

- *likely* -- a script/image/stylesheet/frame tag, a preload or
  `preconnect` hint, a `Link` header, a redirect on the way in;
- *maybe* -- a Content-Security-Policy allow-list entry (github.com's
  names ~77 hosts, a page load touches 3), a URL inside an inline script,
  a form target. Never ticked by default;
- advertising and analytics hosts are also never ticked by default, even
  when they do not open directly.

A host that opens directly is left out (routing it would only add
traffic), unless it answers `403`/`451` directly and something else
through the tunnel -- a regional refusal. A direct attempt that is reset
or refused is made once more a moment later: a block resets every time, a
passing glitch does not, so one bad try is not taken for a block (a
timeout is not retried -- it would cost the whole limit). A host an enabled list already
covers, or one of your own lists on the router, is not probed.
Subdomains of the scanned domain are not listed: its own entry covers
them. Only *exact hosts* are ever suggested, never a whole CDN zone
(`cloudfront.net`, `amazonaws.com`, ...), which would route every site
served through it.

In the bot, after you add domains to a list (`➕ Записи` / `➕ Новый
список`) the confirmation carries `🔎 Найти связанные домены`. The result
screen numbers the hosts; the buttons tick them, and `✅ Добавить
выбранные` adds the ticked ones with the ordinary `routes_add`. Nothing
is added without that tap. (`/routes <router> add …` has no such button:
a slash command has no chat to attach it to.) The CLI form prints the
same report and, with `--add <list>`, adds the recommended hosts to an
existing list.

### Addresses, for apps that connect by IP (calls)

A domain entry catches everything that asks DNS for the name: the router
sees the answer and routes the address. An app that sets up a call does
not -- it connects to a media server's address it was handed over its own
signalling, or remembered, or resolved with its own DoH; the router's DNS
never sees the name, and only an *address* entry catches the connection.
So the scan also reports the IPv4 addresses that the scanned domains and
the hosts that need the tunnel resolve to (by the router's own resolver).
They are offered separately and never added on their own: in the bot a
`🔢 + IP` switch under the result (off by default), in the CLI `--ip`
together with `--add`.

They go to an **IP companion list**, `<list>-ip`, the same pairing the
ready-made lists use (`youtube` + `youtube-ip`) and created like its base
(interface, `exclusive`, disabled). It is a list of its own on purpose:
call traffic is UDP, which a SOCKS-based `Proxy0` may not carry while a
WireGuard or TUN interface does, so the companion can be rebound by
itself (`routes set <list>-ip --iface=OpkgTun0`). If `<list>-ip` is a
preset's, the entries go to `<list>-ips` instead -- a preset sync would
rewrite the other one.

Not offered, because adding it would do more harm than good: a private,
reserved or sinkholed (`0.0.0.0`) address; a **Russian** address (a
poisoned DNS answer is typically one, and Russian services must not leave
through a foreign exit -- the daemon's range table, `georanges`); one of
**Cloudflare's** published ranges (an anycast address serves thousands of
unrelated sites, so a `/32` for it would route every one of them); and
anything past 8 per name. The count left out is shown. The domain's own
page does not have to open: for a name with no website at all (an app's
host) the scan still returns its addresses.

What this is not: the addresses a name resolves to are a snapshot --
services change them, so the companion needs refreshing now and then --
and they cover only what the name points at. The relay servers a call app
is handed during the call are in the provider's address ranges, not behind
the domain; for the apps that have such a list -- Telegram, WhatsApp and
Discord today (not Zoom or Signal) -- the ready-made `<name>-ip` lists
carry the provider's ranges (`routes preset add <name> --ip`, or `Домены +
IP‑диапазоны` in the bot).

Limits, stated plainly: one page is read and no script is run, so a page
that is an empty shell for a JavaScript app, or a bot-check page, shows
little (the scan says so), and hosts a script decides to contact later
are not seen -- on habr.com's feed a browser touched 13 hosts and the
scan found 11 of them. At most 3 domains per scan, 30 hosts probed (the
rest are counted), 35 s in all, 2 MiB of page. Redirects are followed
only to public names on ports 80/443, at most 5 hops. The page is
fetched by the router through your own tunnel, so the site sees the
tunnel's address. A scan changes nothing on its own.

## Ready-made lists (`routes preset`)

`internal/presets/data/` ships curated per-service lists — `youtube`,
`telegram`, `discord`, `github`, … in ~10 category groups — generated
from Geo-Aggregator (domains) and `lord-alfred/ipranges` + Telegram's own
publication (CIDR) by `cmd/geo-gen`, refreshed daily in CI (see
`internal/presets/data/README.md`).

```
keenetic-xray routes preset list                 # browse, with ✓ / ⬆ marks
keenetic-xray routes preset show youtube
keenetic-xray routes preset add youtube --ip      # bind list "youtube" (+ "youtube-ip")
keenetic-xray routes preset add youtube --iface=Wireguard4
keenetic-xray routes preset sync youtube          # or --all
keenetic-xray routes preset update                # pull fresh lists from the repo now
```

Bot: `📍 Маршруты` → `📦 Готовые списки` → category → service →
`Добавить (домены)` / `Домены + IP‑диапазоны`; `🔄 Обновить из
репозитория` on the category screen.

**A list can be shorter than its source.** A router's object-group has a
limited size, so the generator caps a domain list at 250 entries and a CIDR
list at 250 (`max_domains` / `max_cidrs` in `sources.json`, with room to
spare). A domain list is first **folded**: a name whose parent domain is also
in the list is dropped, because the router's DNS routing matches subdomains
itself (`mail.google.com` adds nothing next to `google.com`), so a fold never
loses coverage. What does not fit after that is cut in this order: the
service's **pinned** main domains (`keep` in `sources.json` — `google.com`,
`googlevideo.com`, `microsoftonline.com`, `icloud-content.com`, …), then the
names that cover the most others, then the shortest of the rest; the regional
zones of one brand (`google.de`, `google.co.uk`, … — a family of five or more
that differ only by a country suffix) go last, the family's head excepted. A
pinned name the source no longer carries is reported in the run summary, never
invented. Subnets are kept largest first.

A list that was cut says so: `routes preset list` and the bot show `250 из 827`
instead of `250`, `routes preset show` and the preset's screen say how much was
left out, and `source_count` in `manifest.json` holds the figure (the number of
names after the fold, or of subnets after merging siblings; set only when the
cut happened, kept while the list itself is unchanged so the daily refresh does
not commit over it, and absent from manifests written by an older generator).
A name or subnet that is missing from a cut list may simply not have made the
cut — add it by hand with `routes add <list> <name>`. A list that is already
applied picks the new selection up through preset drift (`routes preset sync`),
which also drops the regional zones of a brand (`google.de`, `google.ru`, …)
from a cut list; one you actually use can be added back the same way.

**Public DNS inside an IP list.** A provider's published ranges include its
public resolver: `google-ip`, `youtube-ip` and `google-ai-ip` carry Google Public
DNS (`8.8.8.0/24`, `8.8.4.0/24`). Bound to the tunnel, such a list sends the DNS
of every LAN device that has a resolver hard-coded (a Chromecast, a TV, an app
doing DoT/DoH on its own) into the tunnel too. That keeps the provider from
spoofing the answers and opens DoT/DoH to a resolver that is blocked direct,
but a device is left without name resolution if the tunnel carries no UDP/53.
The lists are **not** changed; `routes preset show`, `routes preset add --ip` and
the bot's preset screen name the services a list covers (Google, Cloudflare,
Quad9, OpenDNS — `presets.ResolversIn`), and a list you do not want them in can
be edited with `routes del <list> 8.8.8.0/24 8.8.4.0/24`.

**Where the lists come from at runtime.** The embedded copy is the
baseline. The daemon also keeps a live overlay at
`<config dir>/presets/` and refreshes it from the repo's
`internal/presets/data/` on `main` once a day (and on
`routes preset update` / the bot button) — so a router picks up a
refreshed list **without a reinstall**. Every fetched line is re-checked
through `config.ClassifyRouteEntry` before it's written; a list that
fails to fetch or collapses to a fraction of its size is left as it was.
Turn the auto-pull off with `presets_no_auto_update` in config
(`presets_source_url` overrides the location for a fork). Same trust
level as `internal/xraycore` fetching xray-core from this repo's
releases.

`add` creates a route list named after the preset (`youtube`, and with
`--ip` also `youtube-ip`) and records which preset + content revision it
came from (`RouteList.Preset` / `PresetRev`). Such a list is **managed**:
a re-`add` or `sync` overwrites its entries wholesale from the active
preset — keep hand-tuned domains in a separate list. `preset add` refuses
to take over a list of the same name that was made by hand.

The bot/CLI compare a bound list's current entries against the active
preset (overlay if present, else embed) and show `⬆ +N −M` when they
differ; `sync` pulls the new version in. The comparison is per-entry, so
one added or removed domain shows up.

CIDR companions (`<service>-ip`) exist only where the provider's IP block
is genuinely that service's own and stays small after aggregation —
YouTube/Google, Meta/Instagram, X, Telegram, Cloudflare, Discord,
Perplexity, and a few more. Whole clouds and CDNs (AWS, Azure, Microsoft,
GitHub, OpenAI — whose published ranges are mostly Azure) are
domains-only.

## `--exclusive`

Adds `reject` to the route: when `Proxy0` is down, matched traffic is
dropped rather than sent out the WAN unprotected. Off by default —
availability over leak-prevention — because the failover daemon normally
keeps a tunnel live regardless.

## Video stalls through the tunnel? MSS clamping

If routed video (Instagram Reels, YouTube Shorts) plays for a few
seconds, freezes ~20 s, then resumes — sometimes to a black screen —
it's a **PMTU black hole**, not a routing problem. The LAN client
negotiates a TCP MSS of ~1460 against the router's 1500-byte MTU, but
those full-size segments don't fit the `Proxy0 → xray → xhttp/REALITY`
path, and large transfers stall on retransmit. It affects traffic
*forwarded* by the router only — a client app running its own xray
(Happ, an AWG tunnel) sizes its own segments and isn't touched, which is
why "direct on the phone" works while the router doesn't.

Fix: `keenetic-xray transport mss auto` (= MSS 1360). It adds one
`iptables` mangle rule tagged `keenetic-xray-mss` that clamps forwarded
TCP SYNs. Presets: `1400` milder, `1280` most headroom, `off` to remove.
Applies only while `Proxy0` is on; removed on `proxy0 off`; `iptables`
is installed via `opkg` if missing; the daemon re-asserts the rule every
2 minutes in case the firmware flushes it. In the bot: the `📶 MSS`
presets on `⚙️ Порты и транспорт`, or `/proxy0 <router> mss auto|off|N`.

## Routing through WireGuard instead of Proxy0

`routes ... --iface=` also accepts a `WireguardN` name, not just
`ProxyN`. Two ways to have one:

- **Your own Keenetic WireGuard tunnel.** If you already run a WG client
  interface to a VPS (configured in the Keenetic web UI), just point a
  list at it: `routes set <list> --iface=Wireguard2`. The tool writes
  `dns-proxy route object-group … Wireguard2 auto` and nothing else --
  the tunnel itself is yours to manage.

- **The in-router WG transport** (`transport wg on`). This stands up a
  `WireguardN` interface *to the local xray* -- `LAN → WireguardN → xray
  wireguard inbound → VLESS/xhttp out` -- as an alternative router→xray
  hop to Proxy0/SOCKS. The tool owns this interface end to end: it picks
  the lowest free `WireguardN`, generates the xray-side X25519 keypair +
  a pre-shared key, lets KeeneticOS generate its own keypair and reads
  the public key back, and wires the peer. The interface is marked
  `description keenetic-xray-wg`; **only** that interface is ever read or
  removed, so your hand-made WG tunnels are untouched. It gets MTU 1280
  and KeeneticOS's `ip tcp adjust-mss pmtu`, so the PMTU stall above
  doesn't apply here. Coexists with `Proxy0`. `transport wg off` (or a
  package purge) removes the interface; the daemon re-asserts it on
  start. Bot: `🔌 WG-транспорт` under `⚙️ Порты и транспорт`, or
  `/proxy0 <router> wg on|off|show`.

  It is a lateral choice, not an upgrade: WireGuard adds ChaCha20 over a
  localhost hop and ~60 bytes of encapsulation. Reach for it when you
  want the cleaner Keenetic routing integration (policies, `ip route`,
  `dns-proxy route` all target a real interface), not for raw speed.

## Routing through an OpkgTun interface (experimental)

`routes ... --iface=` also accepts an `OpkgTunN` name, and
`transport tun on` stands one up for you: `LAN → OpkgTunN → xray tun
inbound → VLESS/xhttp out`. A third router→xray hop next to Proxy0 and the
WG transport, with no SOCKS hop, no encapsulation, and no extra process --
xray's own `tun` inbound attaches to the kernel device KeeneticOS creates
for the interface.

What sets it apart is that it can go *offline*. The interface only has
carrier while a process holds its device, and KeeneticOS withdraws every
`auto` route through an interface without carrier. Measured on KeeneticOS
5.1 (aarch64): the routes are gone about a second after xray stops, so
listed traffic goes straight out the ISP instead of into a dead proxy, and
they are back 2-3 seconds after xray returns (xray start to carrier: 2-4 s).
Proxy0 needs a ping-check profile bound to it to get the same behaviour;
this needs nothing. `interface OpkgTunN down` / `up` is an instant kill
switch on top of that (route withdrawn in under a second, back in about two,
with xray running throughout).

Carrier only tells that xray is *running*, not that the tunnel *works*: with
the VLESS server down or blocked, xray still holds the device and everything
routed into the interface goes nowhere. So the daemon runs a **gate**
(`internal/tungate`): every 5 seconds it checks the live tunnel through
xray's SOCKS inbound (the same health-check URLs as the failover, not
through the TUN, so it keeps working while the gate is closed); three
failed checks in a row close the interface (`interface OpkgTunN down`),
the first success opens it again. A routine xray restart fits inside the
three checks and never trips it. The bot is told when it closes and opens,
`status` / `doctor` show it, and the reconcile loop does not "repair" an
interface the gate holds down on purpose.

- **Ownership.** The tool picks the lowest free `OpkgTunN` and marks it
  `description keenetic-xray-tun`; only an interface carrying that mark is
  ever read, changed or removed, so someone else's `OpkgTun0` (the
  AmneziaWG-go and tun2socks guides both build on it) is never touched.
  It is created `security-level public`, MTU 1500 (`tun_transport.mtu`,
  1280..1500), `ip tcp adjust-mss pmtu`, and deliberately **without**
  `ip global`, so it can never become a default-route candidate. The
  interface name maps to the kernel device by lowercasing
  (`OpkgTun0` → `opkgtun0`).
- **Checked before anything is changed.** `transport tun on` asks the
  installed xray-core to build a config with a `tun` inbound
  (`xray run -test`) before it touches the router, so a core from before
  the inbound existed is refused with xray's own message.
- **A tun inbound that won't start can't take the proxy down.** The inbound
  lives in the production xray process, and an xray that exits on startup
  is restarted by the supervisor for as long as it keeps dying. So when
  production crashes 3 times within 90 s of a config that carried the
  inbound, the daemon rewrites the config without it, tells you (bot
  event), and tries once more after 30 minutes. `transport tun off` and
  `on` again retries at once.
- **Don't route the VLESS server itself into it.** xray's own outbound
  connections follow the same routing table as everything else; a list
  that covers the server's address sends xray's connection back into its
  own tunnel.
- `transport tun off` stops the daemon's xray from carrying the inbound,
  waits for it to let go of the device, and only then removes the
  interface; lists that targeted it are not touched (they are named in a
  warning). The daemon re-asserts the interface at start and every two
  minutes, and a package purge removes it.

Status: verified on a real router (KeeneticOS 5.1, aarch64) with a LAN
client: static routes and DNS routes into the interface carry TCP and UDP
(a STUN query returns the tunnel's exit address), and the router NATs the
LAN sources leaving the interface itself -- xray sees them as the interface
address, `ip global` is not needed. Killing xray puts the client back on the
ISP within about a second (the routes are withdrawn the moment the carrier
goes); a restarted xray has carrier 2-4 s after it starts and the routes are
back about a second later. `interface OpkgTunN down` / `up`, which the gate
uses, take effect in ~1.4 s / ~2 s. The extra cost of the hop is small: an
HTTPS request took ~300 ms through the tunnel against ~200 ms direct, a STUN
round trip ~65 ms against ~20 ms. Enable it with `keenetic-xray setup`
(option 5), the bot, or `transport tun on`.

**Throughput depends on the xray core.** On the cores up to `v26.9.30` --
gVisor inside xray's `tun` inbound, the former default `v26.3.27` included -- it is
the price of the TUN. Measured with `v26.9.30` on the same router (2 cores,
497 MB) with a LAN client downloading one large file for 20 s per path, the
same client and the same xray each time:

| path | 1 stream | 4 streams |
|---|---|---|
| straight out the WAN | 397 Mbit/s | 584 Mbit/s |
| through xray's SOCKS inbound (the Proxy0 path) | 167 Mbit/s | 118 Mbit/s (one stream was refused by the file server, so 3 effective) |
| through the TUN (MTU 1500, the default) | 55.5 Mbit/s | 81.8 Mbit/s (3 effective streams, see the MTU run below) |

The TUN path saturates the CPU: ~70-100% busy over both cores, xray at about
one core (99-115%), another ~30% in softirq (NAT). xray's `tun` inbound
terminates every TCP flow in a userspace stack, one packet at a time, in a
single dispatcher -- so more streams do not help much. That is plenty for
lists of services (4K video is ~25 Mbit/s, messengers and browsing are
nothing), but not for bulk downloads: keep those on Proxy0. Other effects of a
heavy transfer: the gate did **not** trip (its checks still got through at
100% CPU); xray's resident memory grew from ~54 MB to ~110 MB and stays there
(Go keeps it), and free memory fell to ~85 MB at the peak on a 497 MB router.
`transport tun mtu <1280..1500|auto>` changes the MTU of the interface and of xray's inbound together. A larger one means fewer packets for the userspace stack that limits the throughput, and it pays: an A/B/A/B run on the same router, 1280 / 1500 / 1280 / 1500 with one stream and then 1280 / 1500 with four, gave 52.0 / 52.5 / 49.4 / 58.4 Mbit/s and 71.0 / 81.8 Mbit/s -- 1500 ahead in every pair, +9% with one stream and +15% with four (the device counters agree: +7%, +19%, +14%). The clients' segments grew from 1228 to 1448 bytes, so the change really reached xray's stack. Hence the default is 1500; an interface an older version made with `ip mtu 1280` is re-applied by the daemon's reconcile. The CPU load is the same, so what improves is the work per packet, not the ceiling -- on these cores the TUN stays ~3x slower than SOCKS. Not measured: IPv6, a faster router.

**`v26.10.21` and newer are much faster.** Upstream replaced gVisor in the TUN
inbound with Xray's own lightweight TCP/IP stack (xray-core #7130 and #7179:
the device is opened with offload, so TCP segments of up to 64 KiB cross it
per syscall), and the owner of the test router saw **250+ Mbit/s** through the
TUN on it with `v26.10.21` -- far above the 55-80 Mbit/s in the table. That
number comes from a speed test he ran himself, not from the harness behind the
table, so it is only roughly comparable; everything above this paragraph,
including "~3x slower than SOCKS" and the MTU run, was measured on gVisor
cores. Not measured on the new stack: CPU and memory under load, the gate under
load, the MTU, IPv6. The default core has been newer than that since
`v26.11.9`, so a router without a pinned tag has this stack; one pinned to an
older tag returns to the default from the bot
(router card, "🧩 Ядро xray", "✅ Стабильное") or with `keenetic-xray
internal ensure-xray-core --tag=stable`.
