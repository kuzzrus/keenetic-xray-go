// Package botcontrol implements the protocol between a router's polling
// agent and the VPS control-server, and (agent.go) the router-side
// client. The control-server itself (Telegram bot, HTTP server, command
// queue) is a separate binary -- it runs on different infrastructure with
// different concerns, so it doesn't belong in the router's single binary
// the way the agent does.
package botcontrol

import "time"

// Action names a unit of work an agent can execute. Kept as plain
// strings (not run through a Go type per action) since both sides only
// ever need to route on the string and log it -- a heavier action
// registry would be premature for the command set this project has.
const (
	ActionStatus        = "status"
	ActionDoctor        = "doctor"
	ActionSwitchPrimary = "switch_primary"
	ActionSwitchBackup  = "switch_backup"
	ActionProfileList   = "profile_list"
	ActionSubSetURL     = "sub_seturl"
	ActionSubRefresh    = "sub_refresh"
	ActionSubList       = "sub_list"
	ActionSubSetPrimary = "sub_setprimary"
	ActionSubSetBackup  = "sub_setbackup"
	// ActionSubAuto: args[0] = "off", "on" or an interval in hours; no args
	// just reports how the daemon keeps the subscription fresh by itself.
	ActionSubAuto = "sub_auto"
	// ActionSetPrimarySource / ...Backup...: args[0] = a vless:// link or
	// an http(s):// subscription URL; args[1] = optional selector (index,
	// Remark substring, or "" for the first). Feeds one slot from its own
	// source.
	ActionSetPrimarySource = "set_primary_source"
	ActionSetBackupSource  = "set_backup_source"
	ActionProxy0Show       = "proxy0_show"
	ActionProxy0On         = "proxy0_on"
	ActionProxy0Off        = "proxy0_off_checked"
	// ActionProxy0Config: args[0]=protocol ("socks5"|"http"|""=keep),
	// args[1]=Keenetic interface ("Proxy0"|"Proxy1"|...|""=keep). Saves
	// and, if Proxy0 is already on, re-points it (bringing the old
	// interface down first when that changed).
	ActionProxy0Config = "proxy0_config"
	// A move lowers the old interface. Never send it to an agent that
	// does not check the old interface's routes and policies.
	ActionProxy0Move = "proxy0_config_checked"
	// ActionSetMSS: args[0] = "auto" | "off" | a 1200..1452 decimal. Sets
	// Proxy0.MSSClamp and, while Proxy0 is on, (re)installs the
	// forwarded-TCP MSS-clamp rule -- the PMTU black-hole fix that keeps
	// video from stalling through the tunnel. Installs iptables via opkg
	// if the router doesn't have it.
	ActionSetMSS        = "set_mss"
	ActionDaemonRestart = "daemon_restart"
	ActionEnsureCore    = "ensure_core"
	// ActionUpdateCore: args, in any order: none or "" (reinstall the pinned
	// tag), a "vN.N.N" tag to switch this router onto, "stable" to clear
	// the pin, and the flavor words "lite" / "superlite" / "full" (the build of
	// the tag to run; superlite only to agents from coreChoiceAgent on) or
	// "auto" (no preference). Unlike ensure_core it force-replaces a
	// working-but-older core and then rebinds xray onto the new binary; a
	// flavor word on its own replaces the core only when the flavor differs.
	ActionUpdateCore      = "update_core"
	ActionSelfUpdate      = "self_update" // re-run install.sh on the router (whole keenetic-xray package)
	ActionFailoverShow    = "failover_show"
	ActionFailoverSet     = "failover_set" // args[0]=key, args[1]=value
	ActionWatchdogShow    = "watchdog_show"
	ActionWatchdogEnable  = "watchdog_enable" // ensures a cron daemon exists (installing it via opkg if needed) before writing the entry
	ActionWatchdogDisable = "watchdog_disable"
	ActionWatchdogLog     = "watchdog_log" // restart events only, not routine ticks -- see internal/install.SetWatchdogCron
	ActionDaemonLog       = "daemon_log"   // args[0] optional line count (default 200) -- tail of the daemon's own log file
	ActionSetPorts        = "set_ports"    // args[0]=SOCKS port, args[1]=HTTP port (both as decimal strings)
	ActionSetInbound      = "set_inbound"  // args: socks5|http, on|off
	// DNS-based routes (KeeneticOS 5.0+): named lists of domains/subnets
	// routed through Proxy0. See internal/keenetic.ApplyRoutes.
	ActionRoutesList       = "routes_list"     // no args
	ActionRoutesShow       = "routes_show"     // args[0] optional list name -> config-vs-router drift
	ActionRoutesAdd        = "routes_add"      // args[0]=name, args[1]=space/comma/newline-separated entries (creates the list if new)
	ActionRoutesDel        = "routes_del"      // args[0]=name, args[1]=entries to remove
	ActionRoutesRemoveList = "routes_rmlist"   // args[0]=name
	ActionRoutesToggle     = "routes_toggle"   // args[0]=name, args[1]="on"|"off"
	ActionRoutesSetIface   = "routes_setiface" // args[0]=name, args[1]=interface (ProxyN | WireguardN | OpkgTunN)
	ActionRoutesNames      = "routes_names"    // no args -> one "name\tcount\tstate\tiface" line per list (machine-readable, for the bot's list-as-buttons screen)
	ActionRoutesManual     = "routes_manual"   // no args -> read-only list of the operator's own (non-keenetic-xray) domain route lists on the router
	ActionRoutesScan       = "routes_scan"     // args=1..3 domains -> depscan TSV: the other hosts their pages load and which of them need the tunnel (read-only; the bot adds the ticked ones with routes_add)
	ActionRoutesAddIP      = "routes_add_ip"   // args[0]=list, args[1]=IPv4 addresses/subnets -> into its IP companion "<list>-ip" (created like the list; config.AddCompanionIPs)
	// Built-in curated preset lists (internal/presets), refreshed daily in
	// the repo. See cmd/keenetic-xray/routes_preset.go.
	ActionRoutesPresetList   = "routes_preset_list"   // no args -> TSV: name, service, title, category, kind, count, installed(0|1), driftAdded, driftRemoved, sourceCount, resolvers; first lines are "#gen\t<date>" and "#cats\t<cat>\t<cat>..."
	ActionRoutesPresetAdd    = "routes_preset_add"    // args[0]=preset name; optional "ip", "iface=<IfaceN>", "exclusive"
	ActionRoutesPresetSync   = "routes_preset_sync"   // args[0]=preset name or "all"
	ActionRoutesPresetUpdate = "routes_preset_update" // no args -> pull the latest preset lists from the repo now (the daemon also does this daily)
	// In-router WireGuard transport (LAN -> WireguardN -> xray wireguard
	// inbound -> tunnel). See internal/keenetic.ApplyWGTransport.
	ActionWGTransportShow = "wg_show" // no args
	ActionWGTransportOn   = "wg_on"   // no args -- creates/reconciles the interface, generates keys
	// Older agents would remove even a WG interface in use. Require the
	// checked action on the wire when a newer server talks to an old agent.
	ActionWGTransportOff = "wg_off_checked"
	// In-router OpkgTun transport (LAN -> OpkgTunN -> xray tun inbound ->
	// tunnel). See internal/keenetic.ApplyTunTransport.
	ActionTunTransportShow = "tun_show"        // no args
	ActionTunTransportOn   = "tun_on"          // no args -- checks the xray core, creates/reconciles the interface
	ActionTunTransportOff  = "tun_off_checked" // check routes before releasing the interface
	// Adaptive routing: a conntrack classifier feeding
	// an iptables REDIRECT rule into xray's dokodemo-door inbound, riding
	// whatever profile is already the live egress. See
	// cmd/keenetic-xray/adaptiveroute.go and internal/adaptiveroute.
	ActionAdaptiveRouteShow   = "adrt_show"  // no args
	ActionAdaptiveRouteOn     = "adrt_on"    // no args -- checks/installs ipset+conntrack; turns L7 SNI on too where the firmware can do it (agents before v0.32.136: adaptive routing alone) and sets everything as recommended (since v0.32.138)
	ActionAdaptiveRouteOff    = "adrt_off"   // no args -- clears the REDIRECT rule and the redirect ipset, turns L7 SNI off too (same note)
	ActionAdaptiveRouteFlush  = "adrt_flush" // no args -- clears the ipset + classifier's persisted state, restarts the daemon (see that method's own doc comment for why a bare ipset flush alone made things worse, not better)
	ActionAdaptiveRouteSetTTL = "adrt_ttl"   // args[0] = whole hours (e.g. "12") -- applies live within one classify tick, no restart
	// ActionAdaptiveRouteSetBlockThreshold: args[0] = threshold (e.g.
	// "8"); a value <= 0 disables ClrBlockPromote's block-widening
	// entirely, not rejected as invalid the way SetTTL's <= 0 is --
	// applies live within one classify tick, no restart.
	ActionAdaptiveRouteSetBlockThreshold = "adrt_blockthr"
	// ActionAdaptiveRouteSetKnownRangeWidth: args[0] = minimum prefix
	// bits a known-range match must have to be used, 1-32 (e.g. "22");
	// rejected as invalid outside that range, unlike SetBlockThreshold's
	// <= 0. Independent of SetBlockThreshold: that one is whether
	// widening happens at all, this one is how far it's allowed to go.
	// Applies live within one classify tick, no restart.
	ActionAdaptiveRouteSetKnownRangeWidth = "adrt_kwid"
	// ActionAdaptiveRouteSetCheck: args[0] = "on" or "off" -- whether the
	// router tries the direct path itself. Live within one classify tick.
	ActionAdaptiveRouteSetCheck = "adrt_check"
	// ActionAdaptiveRouteNames: args[0] = "on" or "off" -- whether the router
	// remembers the sites that have turned out to be blocked, live within one
	// classify tick; no args -> which ones it remembers (human text).
	ActionAdaptiveRouteNames = "adrt_names"
	// ActionAdaptiveRouteList: no args -> what is in the redirect set right
	// now and why, as "#" header lines (counts, counters) plus one
	// tab-separated line per entry. Machine-readable, for the bot's
	// "что в туннеле" screen (see formatAdaptiveList).
	ActionAdaptiveRouteList = "adrt_list"
	// The operator's never-route list (adaptiveroute.Exclusions), kept in a
	// file next to config.json. Exclude/Include take effect on the classify
	// loop and the l7sni capture within a tick; Exclude also takes the
	// entry out of the redirect set at once.
	ActionAdaptiveRouteExclude  = "adrt_excl"   // args[0] = an IPv4 address, a.b.c.d/nn or (since v0.32.138) a site
	ActionAdaptiveRouteInclude  = "adrt_incl"   // args[0] = an entry of the list
	ActionAdaptiveRouteExcluded = "adrt_exlist" // no args -> "#excl <count> <skipped>", then one entry per line
	// L7 SNI hostname detection, a companion to adaptive routing above --
	// feeds the same redirect ipset from a direct NFLOG read of TLS SNI/
	// HTTP Host instead of conntrack timing. See internal/l7capture and
	// cmd/keenetic-xray/l7sni_linux.go. No live-apply path (checked once
	// at the capture loop's own startup, never re-read) -- both of these
	// restart the daemon directly rather than trying rebindXray first.
	ActionL7SNIOn  = "l7sni_on"  // no args -- enables the config flag, restarts the daemon
	ActionL7SNIOff = "l7sni_off" // no args -- disables the config flag, clears the NFLOG iptables rules, restarts the daemon
	// The QUIC (UDP/443) part of the L7 capture, a separate opt-in on top of
	// l7sni_on: off, observe (parse the first datagrams of a flow, count what
	// is found -- names, ECH extensions -- and redirect nothing) or act (a
	// name on a routes list is redirected like a TLS one). Unlike l7sni_on
	// and l7sni_off these restart nothing: the capture re-reads the mode every
	// couple of seconds and the NFLOG rule for UDP/443 is placed on the spot.
	ActionL7SNIQUICOff     = "l7q_off"
	ActionL7SNIQUICObserve = "l7q_obs"
	ActionL7SNIQUICAct     = "l7q_act"
	// ActionL7SNIStats: no args -> what the L7 capture has counted since the
	// daemon started (human text; the same as `transport l7sni stats`).
	ActionL7SNIStats = "l7sni_stats"
	// ActionL7SNIShow: no args -> where the three switches the L7 screen is about
	// stand (adaptive routing, L7 SNI, the QUIC mode) and what to press next --
	// human text, what the screen shows when it opens.
	ActionL7SNIShow = "l7sni_show"
	// ActionExplain: args[0] = a name, a URL or an IPv4 address -> why that site
	// goes through the tunnel or does not: the router's and the config's lists,
	// the adaptive set, the exclusions, the Russian ranges (human text; the same
	// as `keenetic-xray explain`). Read-only.
	ActionExplain = "explain"
	// Keenetic dns-proxy secure upstreams (DoT/DoH). See
	// internal/keenetic.ApplyDNS + internal/dnsupstream.
	ActionDNSShow    = "dns_show"     // no args -> config + live upstreams (human text)
	ActionDNSTest    = "dns_test"     // no args -> latency table for the whole provider catalogue
	ActionDNSTestTop = "dns_test_top" // no args -> TSV "id\tname\tdotMs\tdohMs" (dash = unavailable), top 4 by latency, for the bot's own test-then-apply screen
	ActionDNSPreset  = "dns_preset"   // args[0]=provider id, args[1]="dot"|"doh"|"both"
	// ActionDNSPresetMulti applies several providers together -- the bot's
	// "✅ Применить весь топ" after a test. Each arg is "<id>:<mode>",
	// mode dot|doh|both; the bot passes only the protocols that answered.
	ActionDNSPresetMulti = "dns_preset_multi"
	ActionDNSSet         = "dns_set" // args[0]="dot"|"doh", args[1]=newline/space list ("<ip> <sni>" pairs, or URLs)
	ActionDNSOff         = "dns_off" // no args -> remove every managed upstream

	// Optional router-side components (internal/addons): unbound, nfqws2,
	// conntrack, cron. Surfaced on the bot's 🧩 Дополнения screen.
	ActionAddonList      = "addon_list"      // no args -> TSV: id, title, installed(0|1), running(0|1|-), version, detail
	ActionAddonShow      = "addon_show"      // args[0]=id -> About + one-line state
	ActionAddonStatus    = "addon_status"    // args[0]=id -> free-form health report
	ActionAddonInstall   = "addon_install"   // args[0]=id
	ActionAddonRemove    = "addon_remove"    // args[0]=id
	ActionAddonConfigure = "addon_configure" // args[0]=id, args[1:]=key=value pairs

	// ActionDiag returns the one-shot diagnostic bundle (`keenetic-xray
	// diag`): config with secrets redacted + resolver/addon/rci/keenetic
	// state + daemon-log tail. No args.
	ActionDiag = "diag"

	// RCI -- reading the router config over Keenetic's local JSON API
	// instead of ndmc (`keenetic-xray rci`). All apply live: the agent
	// runs inside the daemon, which owns the RCI client.
	ActionRCIShow  = "rci_show"  // no args -> mode, token set or not, live probe
	ActionRCIOn    = "rci_on"    // no args -> probe, then enable
	ActionRCIOff   = "rci_off"   // no args
	ActionRCIToken = "rci_token" // args[0]=token (KeeneticOS 5.2+), "" clears it; never echoed back
)

// Command is a single unit of work queued for a router by the control
// server, to be fetched and executed by that router's agent.
type Command struct {
	ID     string    `json:"id"`
	Action string    `json:"action"`
	Args   []string  `json:"args,omitempty"`
	Queued time.Time `json:"queued"`
}

// Result is what the agent posts back after executing a Command.
type Result struct {
	CommandID string    `json:"command_id"`
	Output    string    `json:"output"`
	Err       string    `json:"error,omitempty"`
	Completed time.Time `json:"completed"`

	lost bool // the router has not posted one and will not: see Store.Dequeue
}

// PollResponse carries at most one queued command -- the agent executes
// it, posts the Result, and polls again for the next one rather than
// being handed a batch.
type PollResponse struct {
	Command *Command `json:"command,omitempty"`
}

// Heartbeat is a periodic status snapshot the agent pushes to the control
// server (POST /agent/heartbeat) so the router card shows live data --
// active profile, failover state, agent/core version, uptime -- without
// the server having to queue a status command and wait for the answer.
// Status is the already-rendered `keenetic-xray status` text.
type Heartbeat struct {
	Status string    `json:"status"`
	Time   time.Time `json:"time"`
}

// Event is an unsolicited notification the agent pushes to the control
// server (POST /agent/event) when something on the router is worth
// telling the operator about -- a failover switch, the daemon starting.
// Text is already rendered and human-readable; the server/bot only
// prefixes the router ID and forwards it to the chat.
type Event struct {
	Kind string    `json:"kind"` // "failover", "daemon_start", ...
	Text string    `json:"text"`
	Time time.Time `json:"time"`
}

// RouterIDHeader identifies which router a /agent/poll or /agent/result
// request is for. A header, not a JSON body field: the server's auth
// middleware needs it before (and regardless of) parsing any body, and
// /agent/poll has no body at all.
const RouterIDHeader = "X-Router-Id"
