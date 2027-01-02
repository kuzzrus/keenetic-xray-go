# Bot control design

Remote/automatic control of a router's failover setup via a Telegram bot,
built as a VPS control-server plus a polling agent on each router (the
same shape the reference `keenetic_xray_installer` project uses,
reimplemented fresh here -- see `internal/botcontrol`). Full-variant only
(see `docs/full-vs-mini.md`).

## Why polling, not a router-facing listener

The router agent (`keenetic-xray agent`, wired into `keenetic-xray
daemon` -- see below) polls the control server for work; the control
server never connects to the router. Home routers are typically behind
CGNAT or a firewall with no forwarded inbound port, so the control server
having to reach the router would need port-forwarding or a relay the
router doesn't otherwise need. A router able to make one outbound HTTPS
request every few seconds needs neither.

## Two binaries, two trust boundaries

- **`keenetic-xray`** (the router binary) gains no new process: the
  agent runs as a goroutine inside `keenetic-xray daemon`, started when
  `config.json`'s `agent.enabled` is true (see `cmdDaemon` in
  `cmd/keenetic-xray/main.go`). It shares the same in-memory
  `*failover.Daemon` and `*config.Config` the daemon already has --
  commands run through the exact same `Actions`/state machine the local
  CLI does, via `failover.Daemon`'s serialized command channel (see
  `internal/failover/daemon.go`), not a second code path.
- **`keenetic-xray-control-server`** (`cmd/keenetic-xray-control-server`)
  is a separate binary for a VPS, built for `linux/amd64` and
  `linux/arm64` (ordinary VPS architectures -- not the router's
  mipsel/aarch64 pair). It never runs on a router and shares no process
  or config file with `keenetic-xray`.

This matters for trust: the router→control-server link is a real network
boundary (self-signed TLS + bearer token), unlike the in-process
CLI↔daemon relationship on the router side, which is just a Go function
call.

What crosses that boundary is authority, not only data. The agent carries
out what the control server hands it with the daemon's own rights, root on
a router: it rewrites `config.json`, switches servers, installs cores, and
its update command downloads an installer and runs it. So whoever holds the
control server -- the host, its config file with the Telegram token, the
store file (`queue_path`, `queue.json` and its `.registry` copy) with the
routers' tokens, or a chat in `allowed_chat_ids` -- holds every router that
is connected to it, and nothing on the router asks a second time. Put the
control server where you would put the routers' root passwords, and keep
`allowed_chat_ids` short. For the same reason the agent takes no address
but an `https://` one: over plain HTTP its token, which is that authority,
would travel in the clear.

## Wire protocol (`internal/botcontrol`)

Both sides speak plain JSON over HTTPS. `protocol.go` defines the shapes:

```
Command  { id, action, args[], queued }
Result   { command_id, output, error, completed }
PollResponse { command? }   // at most one command per poll
```

- `POST /agent/poll` -- router asks for its next queued command. Empty
  body; the response's `command` field is omitted (`null`) if nothing is
  queued. The agent executes at most one command per poll and always
  posts a `Result` before polling again -- no batching.
- `POST /agent/result` -- router posts the `Result` of the command it
  just ran, as the raw JSON body (no wrapper type). A result that could
  not be delivered is sent again until it is, before anything new is
  fetched. The agent cuts an answer to 256 KB, from the middle; if the
  server turns a result down for good (400, 413) the agent drops it and
  goes on.
- `POST /agent/heartbeat` -- every `HeartbeatInterval` (30s) the agent
  pushes a `Heartbeat` (`{status, time}`) whose `status` is the rendered
  `keenetic-xray status` text (active profile, failover state, agent and
  xray-core version, uptime, Proxy0, subscription age). The server stores
  it on the router record; the router card shows it verbatim, so the card
  is live without queuing a `status` command and waiting. Opt-in on the
  agent: `AgentOptions.StatusFunc` supplies the text, and is nil (no
  heartbeat) in minimal deployments and tests.
- `POST /agent/event` -- router pushes an unsolicited `Event`
  (`{kind, text, time}`) when something happens the operator should hear
  about without asking: a failover switch, the daemon starting. `text`
  is already rendered (in Russian, by `renderFailoverEvent`); the server
  hands it to `ServerConfig.OnEvent`, which the control-server wires to
  the bot's `NotifyEvent` -- one Telegram message per allowed chat,
  prefixed with the router's name. Best-effort both ways: the daemon's
  event channel is buffered and lossy, and a failed POST is dropped.
- `GET /fingerprint` -- unauthenticated, serves the server's certificate
  fingerprint in plaintext for first-trust bootstrapping (see below).

Events originate in `failover.Daemon`: the state machine's `onTransition`
hook feeds both the `status` history ring and `Daemon.Events()`;
`botcontrol.FailoverEvents` renders each to an `Event` and the agent's
`Run` loop forwards it.

`FailoverEvents` **coalesces**: one primary-drop-and-recover cycle is
five state transitions (leave primary → cooldown → test recovery →
switch back → confirm → cooldown), but only two are forwarded --
`⚡ primary недоступен — уход на backup` and `✅ primary восстановился
(был на backup N)`. The churn in between is dropped; the goroutine keeps
the drop time to compute that "N". A failed recovery forwards
`⚡ откат на backup на 5 мин — primary не удержался` instead of the recovery
line, and a primary that failed again soon after a return
`⚡ primary снова недоступен — уход на backup на 10 мин`: how long it is left
alone grows with every time (`Event.Wait`). `status` shows what is left of it:
`⏳ primary падает раз за разом: на backup ещё 7 мин, потом проверю его снова`.

On the server side `NotifyEvent` then **rate-limits a flapping router**:
`flapThreshold` (4) `failover` events inside `flapWindowDur` (15 min) →
one `⚠️ primary флапает: N переключений за 15 мин` notice, then both
failover *and* recovery lines are held for `flapMuteDur` (30 min). Only
`daemon_start` clears the mute early, unless the program itself keeps being
started (muted in the same way) -- a `recovered` event does not,
because recover-then-fail-again is the exact pattern being muted (the
earlier design cleared on every recovery, so a fast self-healing flap
never tripped the threshold). `status` also carries a
`⚠️ primary нестабилен: N переключений за час` line off the same
transition history.

Offline detection is server-side and needs no agent cooperation:
`OfflineWatcher` (a goroutine in the control server) scans the registry
every 30s and calls `bot.NotifyOffline` when a router that had been
polling goes silent past `DefaultOfflineThreshold` (90s), and again when
it resumes. A router that has never polled is "not set up yet", not
offline, and is skipped.

- **What has been reported is in the store** (`RouterState.Offline`), so a
  restart of the server changes nothing: a router that was there before gets
  the 90 s once more, which causes no message if it is still there and one if
  it has died in the meantime; one that was reported offline is reported when
  it comes back.
- **A busy router is not offline.** An agent does one thing at a time and
  does not poll while it runs a command, which may take minutes (a core
  update, a package install). The store remembers what the router has
  fetched and not answered yet (`RouterState.Running`) and counts it as
  there for as long as the agent lets such a command take
  (`commandTimeout`).

**Router identity is a header, not a body field**
(`RouterIDHeader = "X-Router-Id"`, in `protocol.go`): the server's auth
middleware needs to know which router's token to check *before* parsing
any body, and `/agent/poll` has no body at all to put it in. Both
authenticated endpoints require `X-Router-Id` plus `Authorization: Bearer
<token>`.

## Trust: fingerprint pinning + constant-time token comparison

The control server's TLS certificate is self-signed
(`GenerateSelfSignedCert`/`LoadOrGenerateCert` in `tls.go`, ECDSA P-256,
long validity since it's never checked for expiry) -- there's no CA to
validate against, so the agent doesn't try. Instead it pins the
certificate's SHA256 fingerprint, SSH-host-key style: `newPinnedClient`
in `agent.go` sets `InsecureSkipVerify: true` and does the real check
itself in `VerifyPeerCertificate`, comparing `SHA256(leaf)` against the
fingerprint from `keenetic-xray agent configure` via
`crypto/subtle.ConstantTimeCompare`. An operator gets that fingerprint
once, out of band, by hitting the unauthenticated `/fingerprint` endpoint
directly (`curl -k https://vps:8443/fingerprint`) when first setting up
an agent.

Router tokens are compared the same way, constant-time, in the server's
auth middleware (`authenticated` in `server.go`) -- a plain `==` would
leak timing information about how many leading bytes matched, in
principle usable to brute-force a valid token faster than guessing it
outright.

The certificate is regenerated only if both `cert_path` and `key_path`
are missing; reusing the same key/cert across control-server restarts
matters because the fingerprint is what every already-configured agent
has pinned -- regenerating it on every start would lock out every router
until each one is manually reconfigured.

## Optional: a real domain + Let's Encrypt (`newAutocertManager`/`dualCertGetter` in `cmd/keenetic-xray-control-server/autocert.go`)

`config.json`'s `domain` field (bare hostname, set by the setup wizard's
domain step, or by hand) turns on ACME issuance via
`golang.org/x/crypto/acme/autocert` -- the one external dependency this
project has. It lives in `cmd/keenetic-xray-control-server` specifically
(a `main` package, so nothing else can import it), not
`internal/botcontrol` which `keenetic-xray` (the router side) also
imports -- autocert carries package `init()` functions, which the
linker can never dead-code-eliminate, so an import from the shared
package would have silently grown the router binary for a feature it
never uses. Motivation for the feature itself: moving the VPS to a new
IP/provider used to mean regenerating the self-signed cert and hand-
distributing a new fingerprint to every router; with a domain, it's just
repointing the A record.

Both trust schemes serve on the same listener at once, chosen per
connection by SNI (`dualCertGetter`): a router dialing the *domain*
(configured with the 3-arg `agent configure` above, no pinned
fingerprint -- ordinary CA trust) gets the ACME-issued certificate;
anything else -- an already-configured router still dialing the raw IP,
pinned to the self-signed fingerprint -- gets exactly the certificate it
already trusts. **Turning on a domain never requires reconfiguring an
existing router.** To move one over deliberately, re-fetch its configure
command (📦 Установка агента on the router's card, or `/add_router`'s
own reply for a new one) -- it reuses that router's existing token, so
this is a same-identity connection-detail change, not a new
registration.

Let's Encrypt's HTTP-01 challenge always dials port 80, independent of
`listen_addr`, but the server does not hold that port: `acmeGate`
(`acmegate.go`) binds `:80` only while the server is itself talking to
the ACME CA, and closes it after `acmeIdle` (three minutes) without a
request. autocert asks the CA at moments it alone decides -- the first
TLS handshake for the domain, then its own renewal timer (when a third
of the certificate's lifetime is left, at most 30 days -- 30 days for
today's 90-day certificates), then retries every half hour after a
failure -- and has
no hook for "about to need the port". All of that is requests from one
`*acme.Client`, though, so the gate is that client's HTTP transport
(`Manager.Client`, set by `attachACMEGate`): the first request opens the
port, and it stays open through the quiet stretches inside one issuance,
when the CA validates while the client merely polls. With a valid
certificate in the cache the CA is not contacted and the port is shut.
While open it serves only ACME tokens (`HTTPHandler` with a 404
fallback -- the library's default redirects to port 443, where this
server does not listen); `journalctl -u keenetic-xray-control-server`
shows every window (`acme: :80 opened …`, `acme: :80 closed`). If the
port can't be bound (something else holds it, or `CAP_NET_BIND_SERVICE`
is missing) the request to the CA fails at once and the reason is
logged -- autocert logs nothing itself, and a renewal failing silently
would let the certificate lapse. The flip side of binding on demand: a
port that cannot be bound is noticed when the CA is next contacted (the
first handshake of a fresh install, or the next renewal), not at
start-up.

The VPS's firewall / cloud security group still has to let port 80 in
from the internet (in addition to `listen_addr`, 8443 by default): the
port is closed on the host most of the time, but the CA has to reach it
during a window. The packaged systemd unit grants `CAP_NET_BIND_SERVICE`
via `AmbientCapabilities` so the unprivileged service user can bind it.
TLS-ALPN-01 (validation on port 443 instead of 80) is no alternative
when something else owns 443 on the VPS.

`autocert_cache_dir` (default `/var/lib/keenetic-xray-control-server/autocert-cache`)
persists the issued certificate and ACME account across restarts --
without it, a restart would re-issue, and Let's Encrypt rate-limits how
often the same domain may be (re-)issued.

## Command queue and persistence (`queue.go`)

`Store` holds the registered routers and, per router, a FIFO of pending
commands, the command it is running and the time it was last heard from, in
one JSON file. What must not get lost -- a router, a command that is queued or
handed out -- is on disk before the call returns (temp file, fsync, rename), and
undone in memory if that fails. What changes with every request (the last poll,
the heartbeat's status) is only marked, and written once a minute and at
shutdown: writing the file for each poll came to 60,000 times a day with three
routers. An empty poll therefore works even if the disk does not.

- **Results are in memory only**, the last eight per router. Who waits for one
  is a goroutine of the same process, and answers hold logs and configs.
  `AwaitResult` waits for a specific command ID.
- **Every command that is fetched gets an outcome.** An agent delivers an answer
  it still has before it polls again, so a poll while the last command is
  unanswered means that there will be no answer (the connection broke, or the
  program was restarted): the store records an error that says so.
- **Commands are for registered routers only.** A button can outlive its router,
  and what it queued would run when one of that name is added again.
- **`queue.json.registry` is a second copy of the registry.** If `queue.json`
  cannot be read, the routers come from there and the bot says so; the damaged
  file is kept as `queue.json.damaged`. Without it, every router would have to be
  configured again, on the spot.

A panic while the bot handles an update, or waits for an answer in the background,
is logged with its stack and reported in the chat (`TelegramBot.survive`): the
server is the only link to every router and must not go down with one screen.

## Telegram bot (`telegram.go`, `telegram_menu.go`, `telegram_wizard.go`)

Long-polls `getUpdates` (not a webhook -- no inbound port needed on the
VPS side either, beyond the agent-facing HTTPS port). Messages *and
callback queries* from chat IDs outside `allowed_chat_ids` are silently
ignored -- no error reply, so an unlisted chat can't even confirm the bot
exists.

### Inline menu

`/menu` (also `/start`) opens a button UI: main menu -> router list ->
per-router card. `setMyCommands` registers `/menu /routers /add_router
/help` so Telegram shows them in its command list.

Most card buttons (`📊 Статус`, `🩺 Doctor`, `⬆️ primary`, `⬇️ backup`,
`🔄 Обновить подписку`, `♻️ Рестарт демона`) enqueue the matching command,
edit the message to `⏳ команда в очереди…`, then a goroutine waits up to
`ResultTimeout` (default 20s) and edits it again with the result (or a
"not answered" note; see "Answers that come late" below). `📦 Установка агента` re-shows the `agent configure`
line; `🔁 Обновить агент` (`upd:` -> confirm -> `self_update`, re-runs
`install.sh` on the router) and `🗑 Удалить роутер` ask for confirmation
first. For all routers at once see "Updating the agents after the server"
below. Callback data is a short `kind:arg` string routed by
`handleCallback`.

Proxy0's on/off has no card button -- it's on by default
(`config.Default`, `install.sh --no-proxy0` opts out) and the daemon
asserts it at startup; `/proxy0 <router> [show|on|off]` is still there as
a text command. Its protocol and interface *are* on a card, under
`⚙️ Порты и транспорт` (below).

`🔗 Источники` (`srcm:`) opens a two-button screen -- `⬆️ Основная`
(`srcp:`) / `⬇️ Резервная` (`srcb:`) -- each starting a one-step dialog:
paste a `vless://` link or an `http(s)://` subscription URL, optionally
followed by a selector (an index or a name substring for a multi-profile
subscription). Applied via `set_primary_source` / `set_backup_source`,
which resolve the source to one profile, merge it into `Config.Profiles`,
repoint the slot index and rebind xray. The two slots can be fed from
independent sources; `Config.PrimarySource` / `BackupSource` remember
where each came from (URL kept in the 0600 config, redacted from every
reply alongside `Subscription.URL`). Setting one slot's source never
fills in an empty other slot -- see internal/botcontrol/commands.go's
setSlotSource; it only warns when the other slot still needs its own.

`sub_refresh` (`🔄 Обновить подписку`) refreshes **everything that has a
source**: the shared `Subscription` if set (`subscription.Refresh` +
`ApplyResult`, which deliberately restores independently-sourced slots
untouched), *and then* each `PrimarySource` / `BackupSource` --
re-resolved via `subscription.ResolveSource` and `UpsertProfile`'d back
over its slot. Without that second pass a provider's node changes (or a
new build's parsing, e.g. the v0.12.0 xhttp `extra` blob) never reach an
independently-sourced slot without re-pasting its URL by hand. Errors on
one source don't abort the others.

The daemon also does this **by itself**: `subscriptionAutoRefreshLoop`
(`cmd/keenetic-xray/subscription_auto.go`) runs the same
`subscription.RefreshConfig` every 12 hours (`subscription_refresh_hours`, off
with `subscription_no_auto_refresh`; `/sub_auto`, `keenetic-xray subscription
auto`). Differences from the button, all because nobody is watching: it fetches
first and only then re-reads the config and transplants the refreshed fields into
it, aborting if the operator changed what the refresh depends on meanwhile (so a
40-second fetch cannot overwrite a change made during it); it reloads the daemon
(a SIGHUP to itself, which restarts xray) only when a server it can use, or one in
its two slots, actually changed -- a server is its connection fingerprint
(`Profile.ImportKey`), so the counters panels put in node names, and a reordered
list, change the file on disk but restart nothing and say nothing; it does not apply a list that came back with less than half of its
profiles (a provider hiccup, or an expired subscription answered with a
placeholder node) and says so instead; a failed fetch is retried after 10 min,
30 min, 2 h and then every 6 h, and the operator hears about it once after a whole
interval of failing; a server that vanished from the provider's list (kept, see
`ApplyResult`) is reported once per wording. Its bookkeeping lives in
`subscription-refresh.json` next to the logs, not in `config.json`; every URL in
its log lines, state file and messages is redacted first. A push to the bot is sent
only when something is worth saying (`Kind: "sub_refresh"`).

There used to be a `📋 Профили` card button (an interactive screen for
picking among *already loaded* profiles by index, `pfp:`/`pfb:`
callbacks). Removed as low-value next to `🔗 Источники` -- it invited
pointing a slot at whatever a subscription happened to currently
contain instead of an explicit source, which is more fragile. The
underlying commands are still text-only: `/profile_list <router>` to
see indices, then `/sub_setprimary <router> <index>` / `/sub_setbackup
<router> <index>`.

`🐕 Вотчдог` (`wdm:`) opens a four-button screen -- `📊 Статус` /
`✅ Включить` / `⛔ Выключить` / `📜 Лог` (`wd_show`/`wd_enable`/
`wd_disable`/`wd_log`, all parameterless so they go through the same
`act:` + `callbackAction` path as `📊 Статус`/`🩺 Doctor` above, not a
dedicated dialog). Controls the cron entry that restarts the daemon if
rc.func ever finds it not running (see `docs/architecture.md`);
`✅ Включить` calls `internal/install.EnsureCron` first, so a router
that's never had a cron package installed gets one via opkg rather than
silently writing an entry nothing will read. `📜 Лог` shows
`watchdogLogPath()`'s tail -- restart events only, not routine ticks, so
an empty log means the watchdog has never had to step in. All four are
also `/watchdog <router> show|enable|disable|log` as text commands.

`⚙️ Порты и транспорт` (`ptm:`) opens the ports and transport screen.

- `✏️ Порты SOCKS/HTTP` (`ptwiz:`) -- the one-step wizard (`wizPorts`,
  same shape as the 🔗 Источники dialogs): paste two numbers separated
  by a space, `SOCKS HTTP`. Applied via `set_ports`.
- `SOCKS5` / `HTTP` on and off (`ptin:<id>:<proto>:<on|off>`) call
  `set_inbound`. The router keeps the port number and omits the disabled
  listener from the live xray config. Both default to enabled. Leave one
  available for tunnel probes and downloads. With SOCKS5 off these use HTTP.
- The WG buttons also appear directly on this screen. The server sends
  `wg_off_checked` so an older agent cannot perform an unchecked removal.
  New agents check both this command and legacy `wg_off` against configured
  lists, the router's routes and connection policies.
  The same version check protects explicit Proxy and TUN shutdowns
  (`proxy0_off_checked`, `tun_off_checked`). Their route and policy checks
  run before changing the router or the saved config. A repeated WG or
  TUN shutdown checks for a leftover marked interface even when disabled.
  It removes only an unused interface owned by this application. If an
  agent does not recognize a protected command, the bot asks the operator
  to update it and does not send an unchecked command.
- `Proxy → SOCKS5` / `Proxy → HTTP` (`ptpr:<id>:<proto>`) select an enabled
  inbound for the Keenetic Proxy interface. Applied via `proxy0_config`
  (`args = [proto, ""]`).
- `✏️ Интерфейс Keenetic` (`ptif:`) -- a one-step wizard (`wizProxyIface`)
  for the interface name (`Proxy0` default, or `Proxy1`, `Proxy2`, …),
  validated by `config.ValidProxyIface`. Applied via `proxy0_config_checked`
  (`args = ["", iface]`). Moving an active Proxy first checks that the
  old interface can safely be brought down.

`proxy0_config` saves the change and, if Proxy0 is already on, re-points
it immediately -- bringing the previous interface down first when that
changed. When Proxy0 is off it's saved for the next enable. Unlike the
CLI setup wizard the control server has no direct view of a router's
current config to show as defaults -- `📊 Показать` on the screen (a
`proxy0_show`) has that. Text equivalents: `/ports <router> <socks>
<http>`, `/proxy0 <router> protocol socks5|http`, `/proxy0 <router>
interface Proxy1`.

`🎯 Адаптивная маршрутизация` (`adrt:`) is one switch. The screen asks the router
first (`adrt_show`, read by `parseAdaptiveShow`) and offers what fits the answer:
only `✅ Включить` while it is off; `📋 Что в туннеле`, `🚫 Исключения`,
`⚙️ Дополнительно` (`adxA:`) and `⛔ Выключить` while it is on; both switches when
the router did not answer, because a queued command runs when it is back. What the
switch turns on is decided on the router (`RouterHandler.adaptiveRouteOn`): the
packages it needs, the redirect, the recommended settings, and L7 SNI too if the
firmware has the NFLOG modules -- one command, at most one restart. An agent from
before v0.32.136 turns on adaptive routing alone, one from before v0.32.138 leaves
the settings as they are. When the answer to `adrt_show` says that they differ from
the recommended ones, the screen adds `↩️ Вернуть рекомендуемые`, which is `adrt_on`
again. `⚙️ Дополнительно` holds the rest (TTL, block size,
width cap, direct check, the memory for sites, the L7/QUIC screen, flush, the SSH
commands); its buttons answer on the same screen, not on the router card.

`🔖 Сайты в памяти` (`adxM:`, in `📋 Что в туннеле`) lists the sites that the
router remembers as blocked (`adrt_names`; with `on` / `off` it is the switch,
`adnam:`). An agent that has this memory adds a `#sites` line to `adrt_list`, and
only then does the card of an address offer `🚫 Исключить сайт` (`adxE:…:s`): older
ones can exclude addresses only.

`📍 Маршруты` (`rtm:`) opens a screen for named DNS-route lists
(KeeneticOS 5.0+): `➕ Добавить` / `➖ Убрать` start a two-step wizard
(list name, then a pasted blob of domains/subnets; `routes_add` creates
the list if new, `routes_del` removes entries), `🔀 Вкл/Выкл` and
`🗑 Удалить список` are one-line wizards (`routes_toggle` / `routes_rmlist`),
`📋 Списки` (`routes_list`) and `📊 Статус` (`routes_show` -- config vs
what's live on the router) are read-only. Every list maps to a router
`object-group fqdn keenetic-xray-<sanitized-name>` plus a `dns-proxy
route ... Proxy0 auto [reject]`; `internal/keenetic.ApplyRoutes`
reconciles the whole set and only ever touches the `keenetic-xray-`
prefix, never a list built in the web UI. The screen text carries the
three Keenetic requirements (router is the DNS server, default policy,
DNS warm-up). `cmd/keenetic-xray/routes.go` is the same logic as a CLI.

After a wizard add, the confirmation offers `🔎 Найти связанные домены`
(`rsq:<token>`; `rsx:` declines). The agent action `routes_scan` (args:
1..3 domains) runs `internal/depscan` -- the page read through the tunnel,
each host it names opened directly and through the tunnel -- and answers
with depscan's TSV, which the bot parses back into a result screen:
numbered tick buttons (`rst:<token>:<index>`, five to a row, ten hosts a
page, `rsp:`), `rsm:` to show the "maybe" hosts, `rsi:` to switch the
addresses (IPs) on -- the scanned domains' own plus the ticked hosts', for
apps that connect by address; they go with `routes_add_ip <list> <ips>`
into the list's IP companion `<list>-ip`, created like its base
(`config.AddCompanionIPs`) -- `rsa:` to add the ticked
ones with the ordinary `routes_add`, `rsx:` to close. A button carries
only an 8-hex token and an index (callback_data is 64 bytes); the result
lives in the bot's memory per session (2 h, 40 sessions), so after a
control-server restart a stale button says so instead of adding nothing.
The bot waits up to `DefaultScanTimeout` (55 s) -- the agent takes the
command on its next 5 s poll, a scan may use its whole 35 s budget, and
the agent's own command limit is 60 s. `/routes <router> add ...` has no
chat to attach the button to, so only the wizard offers the scan.

`🧩 Ядро xray` (`corem:`) opens a screen with `⬆️ Переустановить текущий
пин` (`coreup:`), `✅ Стабильное <DefaultTag>` (`corestable:`), and --
when a prerelease tag is on offer -- `🧪 Пререлиз <tag>` (`corepre:<id>:<tag>`,
the tag riding in the callback data itself, not re-read from a constant
at click time). That tag comes from `TelegramBot.livePrereleaseTag`
(`telegram_menu.go`): a live GitHub-releases lookup via `UpdateChecker`
(`internal/updatecheck`, cached ~1h -- GitHub's unauthenticated API is
60 req/hour) for the newest mirrored `xray-core/<tag>` release actually
newer than `DefaultTag`, falling back to the compiled
`xraycore.PrereleaseTag` if there's no checker configured, the lookup
fails/times out (5s bound), or nothing mirrored beats the stable pin.
This exists because the compiled constant only moves when the control
server itself is redeployed, while a new tag can be mirrored (via
`xray-core.yml`) at any time -- see [[naive-sidecar-plan]]'s sibling
note in memory for the incident that prompted it. Each button enqueues
`update_core` with `""` / `"stable"` / the tag, or with a flavor word
(`full`, `lite`, `superlite`). «↩️ Прежнее» sends `xraycore.PreviousTag`.
What the agent is too old for is not offered, and stopped if asked for
anyway (`core_compat.go`). `update_core`
force-replaces the core binary (from our `xray-core/<tag>` releases,
`Prefer: vendored` so a missing asset errors rather than substituting an
Entware build), persists the chosen tag to `config.xray_core_tag` *after*
a successful fetch, then `rebindXray`s so the supervised xray restarts
onto the new binary. `ensure_core` stays the separate "there's no
working core, repair it" path.

`AppUpdateWatcher` (`updatewatch.go`) is a second, independent consumer
of the same `UpdateChecker`: once a day, it compares `LatestAppVersion()`
against the control server's own `version.Version` and against every
registered router's last-reported agent version (parsed from the first
line of its heartbeat's rendered status text, `"agent: vX.Y.Z (commit)"`
-- see `agentVersionFromStatus`), and DMs every allowed chat
(`NotifyAppUpdate`) the first time either is found behind -- never
repeatedly for the same target version, but again if an even newer
release supersedes one already announced. Mirrors `OfflineWatcher`'s
shape (`Store` + ticker + edge-triggered `Notify`) one file up.

`➕ Добавить роутер` starts a two-step text dialog (`telegram_wizard.go`):
id, then display name. `✏️ Переименовать` (or `/rename <id> <name>`) is
one step over `Store.RenameRouter`. State is per-chat; any `/command`
other than `/cancel` aborts it and still runs.

The router list and every list button carry a status dot -- 🟢 polled
within `DefaultOfflineThreshold`, 🔴 silent longer, ⚪ never connected
(`routerDot`, shared with `OfflineWatcher`). `/status` with no router
named returns that same overview; `🔄 Обновить` on a card just
re-renders it.

### Text commands

Everything the menu does is also a text command, and a few argument-taking
ones are text-only:

```
/add_router <id> [name]    register a router; the bot replies with its agent configure commands in a copyable <pre> block
/remove_router <id>        unregister a router (the agent on the router is left alone)
/rename <id> <name>        change a router's display name
/routers                   list registered routers with a status dot
/status                    overview of all routers (dot, last poll, queue depth)
/backup                    the server's settings as a file, for a move to another server (see "Moving to another server")
/status <router>           rich snapshot: failover state + live profile, uptime, last switch, listening ports, proxy0, subscription age
/doctor <router>           pass/fail health checks (profiles, config, xray-core runnable, proxy0 upstream, free disk) + recent health-check history (ok/fail split, failures by class, latency)
/switch <router> primary|backup
/profile_list <router>
/sub_seturl <router> <url>
/sub_refresh <router>
/sub_auto <router> [off|on|<hours>]   show or set the automatic subscription refresh (default every 12 h)
/sub_list <router>
/sub_setprimary <router> <index>
/sub_setbackup <router> <index>
/set_primary_source <router> <vless://…|url> [selector]   feed the primary slot from its own source
/set_backup_source  <router> <vless://…|url> [selector]
/proxy0 <router> [show|on|off]                  point Keenetic's Proxy interface at the local inbound
/proxy0 <router> protocol socks5|http           which local inbound that interface serves
/proxy0 <router> interface Proxy0|Proxy1|…       which Keenetic Proxy interface to drive
/ports  <router> <socks> <http>                 change the local SOCKS/HTTP inbound ports (live)
/restart <router>               restart the failover daemon (detached; the replacement emits daemon_start)
/ensure_core <router>           (re)install the xray-core binary if it's missing/broken -- vendored build, opkg fallback
/update_core <router> [vX.Y.Z|stable] [full|lite|superlite|auto]   force-replace the xray-core binary and rebind xray; a tag persists in config.xray_core_tag, "stable" clears it; a flavor persists in config.xray_core_flavor
/routes <router> {list|show [name]|new <name> <entries…>|add <name> <entries…>|del <name> <entries…>|rm <name>|on <name>|off <name>}
                               named DNS-route lists (KeeneticOS 5.0+): domains/subnets sent through Proxy0
/update <router>                re-run install.sh (whole keenetic-xray package)
/failover <router> show                        current health-check thresholds
/failover <router> set <key> <value>           tune one (restarts the daemon to apply)
```

`restart` and `update` are also router-card buttons (`update` behind a confirm).

`sub_refresh`, `sub_setprimary`, `sub_setbackup`, `set_primary_source`,
`set_backup_source`, `proxy0 on`/`off`, `proxy0_config` (when Proxy0 is
on, via `proxy0Set`), `failover_set` and `set_ports` all call
`RouterHandler.rebindXray` after saving. If the daemon is
already in its Run loop, that calls `failover.Daemon.ReloadConfig`
-- since `h.Config` is the exact `*config.Config` the Daemon already
holds (wired once in `cmdDaemon`), this refreshes the two fields only
computed at startup (`realActions.proxy`, `Machine`'s own copy of the
tunable failure/recovery counts) in addition to re-applying the current
live role, so it regenerates `xray-production.json` and restarts the
supervised xray process -- **without a full daemon restart and without
touching the Proxy0 interface**. `failover_set` used to skip straight to
a full detached restart instead (the state machine's tunables were fixed
at construction, so nothing shorter would've picked up a changed
threshold); `set_ports` is why that got fixed -- a changed SOCKS port
needs `realActions.proxy` refreshed too, or health-check probes would
keep dialing the old one. If the daemon is still idling (it starts idle
until *both* primary and backup are set) and the config now has both,
`rebindXray` instead kicks a detached `init.d restart` so a setup done
entirely from the bot actually starts serving, with no SSH step.

`set_ports` (`/ports <router> <socks> <http>`, or `✏️ Порты SOCKS/HTTP`
under `⚙️ Порты и транспорт` on a card, a one-step text wizard)
additionally re-points Proxy0's own upstream binding via `proxy0Set` if
Proxy0 is currently enabled -- otherwise LAN traffic routed through it
would keep hitting the port it was last pointed at. That step is best-effort: reported alongside the port
change's own success, not as an overall failure, since the port change
itself already took effect either way.

A text command enqueues and then waits up to `ResultTimeout` for the
router to answer before replying (an online router, default poll interval
5s, feels synchronous). Neither path blocks the update loop: the messages of
one chat are handled in order, but on a goroutine of their own (`inTurn`).

### Answers that come late (`telegram_wait.go`)

Every handler carries in its context what it is for (`origin`: the chat, and for a
button the message and which tap on it). All commands go through `enqueue` and
`await`, which rely on it:

- **A screen is never replaced by an answer to an earlier tap**: `editMessageText`
  drops an edit if the message has been tapped again since. Jobs that own their
  message (the domain scan, the update of all routers) opt out with `stay`.
- **What came of a change is always told.** If the operator has left the screen, or
  the router needs longer than the screen waits (up to 24 h), the answer is sent as
  a message of its own (`📬 …`).
- **A question is not left waiting** (`views`, the actions that change nothing): it
  is not queued for a router that is offline, and taken back when nobody waits for
  the answer any more.

### Notices (`telegram_notice.go`)

What the bot says unasked -- events, offline and online, new versions, the question
after an update of the server -- goes through one ordered queue in memory. It is
retried for up to 12 h while Telegram cannot be reached or asks for a pause, and says
how old it is if that took more than a minute; a chat that refuses for good (it has
blocked the bot) is skipped. Whoever has something to announce, often a router's
`/agent/event` request, does not wait for it.

With a domain, `certWatch` warns in the chat when the certificate has less than 21
days left: `autocert` renews from 30 days on and is silent about failures.

Two servers with the token of one bot take the updates away from each other. Telegram
answers `getUpdates` with 409 then; a server that gets that answer for two minutes says
so in the chat (`watchForRival`, at most every 12 h), with its address and the command
that stops it.

## Configuring a router's agent

```sh
keenetic-xray agent configure <control-server-url> <router-id> <fingerprint-sha256> <token>
keenetic-xray agent enable   # requires the Full variant; see docs/full-vs-mini.md
```

Or, against a control server with `domain` set (see below), the same
command with no fingerprint -- `agentConfigure` accepts either 3 or 4
args:

```sh
keenetic-xray agent configure <control-server-url> <router-id> <token>
```

The token is written to its own 0600 file (`agent.token_file` in
`config.json`, defaulting to `/opt/etc/keenetic-xray/agent-token.secret`)
-- never into `config.json` itself, so it can never leak through
`keenetic-xray status`/`doctor` output or an accidental `cat
config.json`.

## Running the control server

### Installer (systemd hosts)

```sh
curl -fsSL https://raw.githubusercontent.com/kuzzrus/keenetic-xray-go/main/server-install.sh | sudo sh
```

`server-install.sh` downloads the latest release binary for the host's
architecture into `/usr/local/bin`, creates a `keenetic-xray` system
user, installs `packaging/server/keenetic-xray-control-server.service`
(hardened: `ProtectSystem=strict`, `NoNewPrivileges`, writable only under
its config and state dirs), runs the `setup` wizard, and
`systemctl enable --now`s the service. systemd only -- there's no
OpenRC/sysvinit path.

### Self-update from the bot

The main menu's **⬆️ Обновить сервер** button re-runs `server-install.sh`.
The control-server process is unprivileged and can't swap its own binary
or restart itself, so the update goes through systemd: `server-install.sh`
also installs `keenetic-xray-control-server-update.path` (watches
`/var/lib/keenetic-xray-control-server/update.request`, which the service
user *can* create) and `keenetic-xray-control-server-update.service` (a
root `oneshot` running `control-server-self-update.sh`). The bot touches
the trigger file (`TelegramBot.SelfUpdatePath`); the `.path` unit fires
the root oneshot; the oneshot clears the trigger, downloads
`server-install.sh` and runs it. If the trigger file is still there after a
minute, the bot removes it, says so in the chat and gives the command for a
manual update.

`server-install.sh` downloads everything before it changes anything. After the
restart it watches the service for ten seconds: a version that crashes, or
that systemd has to start again, is undone, the systemd units with it, and
`control-server-self-update.sh` tells the chats that the update has failed and
whether the server is running. Only one installer runs at a time (`flock`):
of two, each would take the other's restart for a crash. `packaging/server/test-install.sh` runs all of
this in CI with a real systemd, since the script acts on every server from
`main`, with no release in between.

`setup`, which is run as root, gives the files it writes to the owner of their
directory, or the service could not read them; a key in a directory of root
keeps its owner.

The *old* process is killed mid-flight by that restart, so it can never
announce its own successful replacement -- the message the button's own
reply gives ("переустановка и рестарт через несколько секунд") is only
ever "queued", never "done". `notifyIfUpdated`
(`cmd/keenetic-xray-control-server/versioncheck.go`) is how completion
gets reported instead: on every startup, the *new* process compares its
own `version.String()` against what a small file next to the queue
recorded last run, and DMs every allowed chat -- "✅ Сервер обновлён: vX
→ vY" when they differ, "✅ Сервер запущен: vX" when there's no prior
version recorded (missing or empty file: not just a genuinely fresh
install, but also -- confirmed live -- what an *existing* server's very
first run of this feature looks like, since nothing wrote the file
before it existed; staying silent there instead, the original behavior,
was the actual bug: it meant nobody saw a confirmation on exactly the
update that mattered most). Silent only on an unchanged version -- a
plain restart (a reboot, `systemctl restart` for some unrelated reason)
is not an update and must not be reported as one. An older version than
the recorded one is `server-install.sh` undoing an update that did not
hold, and is reported as that.

### Updating the agents after the server

The same new process then asks whether to update the agents on all routers
(`TelegramBot.ServerStarted`, `telegram_fleet.go`), as the old one is gone
by the time there is anything to update to. The question lists the routers
with an older agent than the server, and names those that need nothing; a
router that has never connected is left out, and with nobody behind the
bot says so instead of asking. `AppUpdateWatcher` skips what the question
has just offered, else each of those routers would get its "доступно
обновление агента" right after it.

`⬆️ Обновить сервер` on a server that is up to date restarts the same
version, which looks like any other restart. So the button leaves the
number of its chat in `update.request.by`; the next process takes it (once,
and only within 20 minutes) and answers that chat alone.

`🔁 Да, обновить` (`updallyes`) queues `self_update` for all of them at
once -- `Store.EnqueueOnce`, so that a router that is away does not collect
one per tap -- and turns the question into a table with a line per router,
which one goroutine redraws as things change:

| Line | When |
|---|---|
| ⏳ | the command waits for the router's next poll |
| 🔴 | so it does, but the router is silent: it updates when it is back |
| 🔄 | the router has fetched it; then: its heartbeat has the new version |
| ✅ ⚠️ ♻️ | what the router's `self_update` event says |
| ⌛ | no word from it within 20 minutes |

The table is complete once no line can change any more, except for the
silent routers: these report in a message of their own later, like any
update that was not started from this button. There is one table at a time;
the same question answered in another chat shows it there too. While it
runs, `daemon_start` events of its routers are not sent.

### Moving to another server

To its routers a server is an address, a certificate and their tokens: a machine that
has all three is the same server to them. `💾 Копия настроек` in the main menu (or
`/backup`) sends these as one JSON file: the registry with the tokens, `public_url`,
`domain` and the port, the self-signed pair, the certificate of the domain from
autocert's cache, and `allowed_chat_ids`. The bot's token is not in it (@BotFather
shows it), and neither are the queues, the ACME account or any path. **Whoever has the
file can pose as the server**, so it belongs in a private chat.

The way back is the same chat, which is what the two servers have in common:

1. Stop the old server, if it still runs: `sudo systemctl disable --now keenetic-xray-control-server`.
2. Run the installer on the new one, with the same bot token and chat ID.
3. Tap `♻️ Восстановить из этой копии` under the file, or send the file to the bot. The
   bot says what it is about to do, and asks.
4. Point the domain's A record at the new server.

These steps are also in the caption of the file, for the day when the old server is gone.
A copy knows nothing of a router that was added after it.

What a restore does (`cmd/keenetic-xray-control-server/move.go`) depends on whether any
router has ever connected to the server that gets the file:

- **None has**: it takes the place of the old server. Registry, certificates, chats and,
  if the old address was a name, the address with its port are replaced, all or nothing,
  and the process starts itself again (`exec`, so systemd sees no crash). Then it says
  what is left to do: whether the A record leads here already, and which port has to be
  open. The certificate of the domain comes along, so the routers can connect before
  Let's Encrypt can reach the new server.
- **Some have**: only routers that it does not know are added. With the address and the
  certificates of the copy it would lose the ones it has.

An IP address stays with its machine. If the routers were configured with one, they are
taken over, but each needs its `agent configure` line again (`📦 Установка агента`): a
domain makes a move much easier. The same goes for single routers that were connected by
the IP address before the server had a domain: the server notes which address each
router dials (`RouterState.Dials`), and the bot names these when it makes a copy and
after a restore.

Each router that arrives is announced with `🟢 … снова на связи`. The details that took
some thought: a tap on a file older than two days comes without the file, so the bot
forwards the message to itself, reads the file from there and deletes it again
(`documentOf`); a server that restarts because of a tap confirms that tap to Telegram
first, or the next process would get it once more (`confirm`).

### `setup`: first-run wizard, then a field editor

```sh
keenetic-xray-control-server setup            # wizard first time, field editor after
keenetic-xray-control-server setup --wizard    # force the full walk-through either way
```

Interactive, and usable with or without the installer -- it only writes
`config.json` and generates the TLS certificate, it never touches
systemd. On a fresh install it's the linear wizard: prompts for the bot
token, the chat allowlist, the listen address, and the public
URL/domain (see above), writes the config at mode 0600, and prints the
certificate fingerprint. Routers are added later from the chat with
`/add_router`.

Re-running it on an already-configured server opens the field editor
instead (`setup_edit.go`, same "wizard first time, editor after" split
as `keenetic-xray setup` on the router) -- prints all four settings,
change one at a time, `w` to fall back to the full wizard. The bot
token is never echoed, only whether one is set. Editing doesn't restart
the service itself; the editor just reminds to run `systemctl restart
keenetic-xray-control-server` when something actually changed.

### Config file

```json
// /etc/keenetic-xray-control-server/config.json, 0600
{
  "listen_addr": ":8443",
  "public_url": "https://vps.example.com:8443",
  "telegram_token": "<bot token from @BotFather>",
  "allowed_chat_ids": [123456789]
}
```

`cert_path`/`key_path`/`queue_path` all have working defaults (see
`cmd/keenetic-xray-control-server/config.go`) and don't need to be set
explicitly. `public_url` is optional -- if unset, the bot's `agent
configure` hints use the `listen_addr` port plus the machine's detected
outbound IP (a `<адрес-сервера>` placeholder only if there's no route);
set it when the server is behind NAT or should be reached by hostname.
`telegram_token` and `allowed_chat_ids` are the only required fields:
there's no sensible "not configured yet" mode for a Telegram bot with no
token or chat allowlist, so a missing or incomplete config file is a
startup error, not a default. A `routers` object is still accepted as a
one-time bootstrap -- its entries are copied into the runtime registry
at startup and then the registry is authoritative.

### Kernel flaw CVE-2026-98432 and MPTCP

The control server listens on a public address of a VPS, so it inherits
the host kernel's bugs. In October 2026 a use-after-free in the Linux
kernel's IPv4 TCP connection handling (a race while handling SYN packets
that carry IPv4 options) was disclosed together with a remote-root proof
of concept that needs a *multipath-TCP* listener on the target. Go >= 1.24
opens MPTCP listeners by default, so every Go server on a modern kernel
qualified -- this one included, until `go.mod` gained `godebug
multipathtcp=0` (`TestListenersDoNotUseMPTCP` keeps it there; it covers the
router agent's binary too). That closes the demonstrated path, **not the
bug**: plain TCP listeners are hit by the same race, so update the VPS
kernel (`apt full-upgrade` and a reboot, or the distro's equivalent). A
server installed from an older release can be covered without updating it
by adding `Environment=GODEBUG=multipathtcp=0` to its unit (`systemctl edit
keenetic-xray-control-server`) and restarting; the same switch works for
any other Go service on the host (xray-core before v26.10.31 included --
that release turned MPTCP off in the core itself).

### Without the installer

```sh
KEENETIC_XRAY_CS_CONFIG=/etc/keenetic-xray-control-server/config.json \
  keenetic-xray-control-server
```

Whether it replaces or runs alongside an existing control server from
`keenetic_xray_installer` is a deployment decision, not a protocol one;
the agent side works identically either way.
