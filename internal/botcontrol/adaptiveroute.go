package botcontrol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/addons"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/featuredeps"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
)

// susaninConfiguredFn reports whether the Phase 1 susanin addon
// (internal/addons) is installed and has been configured with an
// egress interface. addons.State has no dedicated "configured" field --
// Detail is the only cross-package signal susaninAddon.Detect sets:
// "egress <iface>" once configured, "не настроен -- ..." otherwise.
// Used to refuse enabling adaptive routing while susanin's own,
// conflicting REDIRECT/policy-routing dataplane is active -- same idea,
// same conntrack table, see docs/HANDOFF-susanin.md.
//
// A package-level var (not a plain func), same convention as this
// project's other exec-backed checks (keenetic.ndmcRun,
// adaptiveroute.ipsetRun, ...): swapping it in a test is far simpler
// than faking a full addons.Addon and mutating the real, shared,
// process-global addons registry just to exercise adaptiveRouteOn's
// refusal path.
// SusaninConfigured is susaninConfiguredFn for the CLI's own `transport
// adaptive on`, which used to print a warning where the bot refuses.
func SusaninConfigured(ctx context.Context) bool { return susaninConfiguredFn(ctx) }

var susaninConfiguredFn = func(ctx context.Context) bool {
	a, ok := addons.Find("susanin")
	if !ok {
		return false
	}
	st := a.Detect(ctx)
	return st.Installed && !strings.HasPrefix(st.Detail, "не настроен")
}

// adaptiveRouteLAN mirrors cmd/keenetic-xray/adaptiveroute.go's own
// unexported helper of the same name: resolves the LAN interface (real
// kernel device name) and client subnet (cfg.AdaptiveRoute.LANSubnet
// verbatim if set, else the network of the router's own detected LAN IP,
// keenetic.LANSubnet). Duplicated rather than shared -- that command lives in package
// main, so its helpers aren't importable from here. Keep the two in
// sync if the derivation logic ever changes.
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
	return iface, keenetic.LANSubnet(v4), nil
}

// The parts of the adrt_show answer that the bot's screen looks for
// (parseAdaptiveShow). The router and the control server are updated at
// different times: a wording that changes here is one the bot then has to know
// in both forms.
const (
	adaptiveShowOff    = "Адаптивная маршрутизация: выкл"
	adaptiveShowOn     = "Адаптивная маршрутизация: вкл"
	adaptiveShowNoRule = "REDIRECT: НЕ активен"
	adaptiveShowCount  = "Сейчас перенаправлено: "
	adaptiveShowNames  = "🔍 L7 SNI: вкл"
	adaptiveShowBest   = "Настройки: рекомендуемые"
	adaptiveShowTuned  = "Настройки отличаются от рекомендуемых: "
)

// adaptiveRouteShow reports adaptive routing's config plus, when
// reachable, live dataplane state (REDIRECT rule presence, current
// redirect-set size). Informational, like wgTransportShow -- never
// fails just because the router-only bits (LAN detection, ipset query)
// aren't reachable.
func (h *RouterHandler) adaptiveRouteShow(ctx context.Context) (string, error) {
	a := h.Config.AdaptiveRoute
	l7sniLine := "\n🔍 L7 SNI: выкл"
	if h.Config.L7SNI.Enabled {
		l7sniLine = "\n" + adaptiveShowNames
	}
	if h.Config.L7SNI.Enabled || h.Config.L7SNI.QUICMode() != config.L7SNIQUICOff {
		l7sniLine += "\n🔍 " + l7sniQUICStatusRU(h.Config)
	}
	if !a.Enabled {
		return adaptiveShowOff + l7sniLine, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, adaptiveShowOn+" — xray :%d, TTL подтверждённых адресов %s",
		a.EffectivePort(), a.EffectiveOKTTL())
	if bt := a.EffectiveBlockThreshold(); bt > 0 {
		fmt.Fprintf(&b, ", укрупнение блока от %d адресов (потолок /%d)", bt, a.EffectiveKnownRangeMinPrefixBits())
	} else {
		b.WriteString(", укрупнение блоков: выкл")
	}
	b.WriteString("\n" + a.DirectCheckRU() + "\n" + a.NamesRU())
	b.WriteString(l7sniLine)
	if tuned := h.Config.AdaptiveTunedRU(); len(tuned) > 0 {
		b.WriteString("\n" + adaptiveShowTuned + strings.Join(tuned, ", "))
	} else {
		b.WriteString("\n" + adaptiveShowBest)
	}

	if !keenetic.Available() {
		return b.String(), nil
	}
	iface, subnet, err := adaptiveRouteLAN(ctx, h.Config)
	if err != nil {
		return b.String(), nil
	}
	fmt.Fprintf(&b, "\nLAN: %s (%s)", iface, subnet)

	opts := adaptiveroute.RedirectOptions{
		SetName:       adaptiveroute.RedirectSetName,
		Port:          a.EffectivePort(),
		LANInterfaces: []string{iface},
	}
	if adaptiveroute.RedirectInPlace(ctx, opts) {
		b.WriteString("\nREDIRECT: активен")
	} else {
		b.WriteString("\n" + adaptiveShowNoRule + " (нужны 🩺 Doctor/реконсиляция)")
	}
	switch problem := adaptiveroute.QUICRejectProblem(); {
	case adaptiveroute.QUICRejectInPlace(ctx, opts):
		b.WriteString("\nQUIC (UDP/443): отклоняется — клиент сразу переходит на TCP")
	case problem != "":
		fmt.Fprintf(&b, "\nQUIC (UDP/443): правило не поставилось (%s) — к таким адресам QUIC ждёт таймаут клиента", problem)
	default:
		b.WriteString("\nQUIC (UDP/443): правила нет (реконсиляция поставит)")
	}
	excluded := 0
	if path, perr := h.excludedPath(); perr == nil {
		if ex, lerr := adaptiveroute.LoadExclusions(path); lerr == nil {
			excluded = ex.Len()
		}
	}
	if entries, err := adaptiveroute.ListEntries(ctx, adaptiveroute.RedirectSetName); err == nil {
		b.WriteString(adaptiveActivityText(adaptiveroute.TallyEntries(entries), adaptiveroute.Stats(time.Now()), excluded))
	}
	return b.String(), nil
}

// adaptiveRouteOn is the one button of the bot's screen: adaptive routing with
// everything that belongs to it (SwitchAdaptiveOn). It mirrors the CLI's own
// adaptiveRouteOn (see cmd/keenetic-xray/adaptiveroute.go) -- the same
// dependency-check, dependency-install, then dataplane bring-up sequence --
// plus a guard the CLI only ever printed a warning about: refuse outright if
// susanin (Phase 1, the same idea via a different, conflicting dataplane) is
// currently configured. Checked before the ndmc-availability check: it's
// a plain local addon-state read that doesn't need ndmc at all, so
// there's no reason to make it wait behind (or hide behind a failure
// of) a check it's logically independent from.
func (h *RouterHandler) adaptiveRouteOn(ctx context.Context) (string, error) {
	if susaninConfiguredFn(ctx) {
		return "", fmt.Errorf("аддон susanin настроен -- сначала отключите его (🧩 Дополнения → susanin), нельзя запускать оба одновременно (конфликтующий дата-плейн)")
	}
	if !keenetic.Available() {
		return "", fmt.Errorf("ndmc не найден — адаптивная маршрутизация работает только на роутере Keenetic")
	}

	// iptables and ipset are required (an error here stops the switch, with
	// what to type by hand); conntrack is a warning -- without it the redirect
	// still works for new connection attempts, only an already-established
	// flow's immediate re-route degrades to "wait for the client's own retry".
	// See internal/featuredeps and internal/keenetic/conntrack.go.
	deps := h.ensureDeps(ctx, featuredeps.AdaptiveRouting)
	if err := deps.Err(); err != nil {
		return "", err
	}
	if h.Config.AdaptiveRoute.Enabled {
		// On already, so this is about the settings. A redirect that is missing
		// may have been taken out on purpose, because the tunnel is dead: put
		// back from here, it would stay in until the tunnel recovers.
		if h.ReconcileAdaptive != nil {
			h.ReconcileAdaptive(ctx)
		}
		return h.switchAdaptiveOn(ctx, depsNotes(deps))
	}
	iface, _, err := adaptiveRouteLAN(ctx, h.Config)
	if err != nil {
		return "", err
	}
	if err := adaptiveroute.EnsureIPSet(ctx, adaptiveroute.RedirectSetName); err != nil {
		return "", fmt.Errorf("создание ipset: %w", err)
	}
	if err := adaptiveroute.EnsureRedirect(ctx, adaptiveroute.RedirectOptions{
		SetName:       adaptiveroute.RedirectSetName,
		Port:          h.Config.AdaptiveRoute.EffectivePort(),
		LANInterfaces: []string{iface},
	}); err != nil {
		return "", fmt.Errorf("установка REDIRECT: %w", err)
	}
	return h.switchAdaptiveOn(ctx, depsNotes(deps))
}

// SwitchAdaptiveOn makes cfg what the one switch stands for, and saves it to path:
// adaptive routing with the recommended settings and, where the firmware can do
// it, the site names that go with it (L7 SNI). The bot's button and the CLI's
// `transport adaptive on` both come here once the redirect is in place. Nobody has
// to know what else there is to set: whoever wants something else sets it after
// that, and what had been set before is in notes.
//
// The names make the rest better: a site of the operator's own lists is caught
// even if its device asks a DNS server of its own, and the direct check can ask
// for the very name that the device asked for, which is what much of the blocking
// goes by. They are not a condition, though: a firmware without the NFLOG modules
// gets adaptive routing without them, and notes says so. The QUIC mode is not among
// the recommendations and stays as it is.
//
// namesDeps installs what the capture of the names cannot run without; namesRules
// places its rules, and may read the config from disk for it. restart says that the
// daemon has to start anew for the names. notes are lines for the end of the reply,
// each after a newline.
func SwitchAdaptiveOn(ctx context.Context, cfg *config.Config, path string, namesDeps, namesRules func() error) (restart bool, notes string, err error) {
	adaptive, names := cfg.AdaptiveRoute, cfg.L7SNI.Enabled
	if !names {
		if err := namesDeps(); err != nil {
			notes += namesImpossible(err)
		} else {
			restart = true
		}
	}

	cfg.AdaptiveRoute = adaptive.Recommended()
	cfg.AdaptiveRoute.Enabled = true
	cfg.L7SNI.Enabled = names || restart
	if err := cfg.Save(path); err != nil {
		// Not saved, so not switched: left in memory, it would be reported by
		// the next "show" and written out by the next unrelated save.
		cfg.AdaptiveRoute, cfg.L7SNI.Enabled = adaptive, names
		return false, "", err
	}
	if tuned := adaptive.TunedRU(); len(tuned) > 0 {
		notes += "\n↩️ Настройки теперь рекомендуемые, было: " + strings.Join(tuned, ", ")
	}

	if restart {
		// Whether the firmware can do it shows only here. namesDeps loads the
		// kernel modules that it finds as files and takes the others for built in;
		// without them the rules of the capture do not go in.
		if err := namesRules(); err != nil {
			restart, cfg.L7SNI.Enabled = false, false
			notes += namesImpossible(errors.Join(err, cfg.Save(path))) + clearNameRules(ctx)
		}
	}
	return restart, notes, nil
}

// switchAdaptiveOn is the rest of adaptiveRouteOn, once the redirect is in
// place: the settings, and making them take effect. notes is what the steps before
// have to say, for the end of the reply.
func (h *RouterHandler) switchAdaptiveOn(ctx context.Context, notes string) (string, error) {
	wasOn := h.Config.AdaptiveRoute.Enabled
	restart, more, err := SwitchAdaptiveOn(ctx, h.Config, h.ConfigPath,
		// Only what the capture cannot run without: the optional conntrack has
		// just been tried for adaptive routing, and once more would be a second
		// `opkg update` out of the same time budget.
		func() error { return h.ensureRequiredDeps(ctx, featuredeps.L7SNI).Err() },
		func() error {
			if h.ReconcileL7SNI == nil {
				return nil
			}
			return h.ReconcileL7SNI(ctx)
		})
	if err != nil {
		return "", err
	}
	notes += more

	const done = "Адаптивная маршрутизация включена"
	switch {
	case restart:
		// The capture starts with the daemon and only then. The restart also
		// has xray come up with the port that the REDIRECT rule points to.
		err := h.restartDaemonDetached()
		if err == nil {
			return done + ", программа на роутере перезапускается…" + notes, nil
		}
		notes += fmt.Sprintf("\n⚠️ автоматический перезапуск не удался (%v) — нажмите ♻️ Рестарт демона на карточке роутера, без него не заработает распознавание имён", err)
	case wasOn:
		// xray listens on that port already, and starting it anew would only cut
		// the connections that go through it. The settings themselves are read
		// by every pass of the classifier.
		return done + notes, nil
	}
	if !h.rebindXray(ctx) {
		// The REDIRECT rule above is already live and will keep sending
		// matched traffic to xray's dokodemo-door port -- but if xray
		// itself hasn't regenerated its config to actually listen there
		// yet, that traffic is silently dropped until it does. Say so
		// plainly instead of claiming success: this exact silent gap is
		// what made rebindXray's old bug (see its own doc comment) look
		// like "works after a manual restart, not before" from the bot.
		notes += "\n⚠️ не удалось применить живьём (демон не ответил) — нажмите ♻️ Рестарт демона на карточке роутера, иначе редирект уже активен, а xray его пока не слушает"
	}
	return done + notes, nil
}

func namesImpossible(err error) string {
	return fmt.Sprintf("\n⚠️ Узнавать сайты по имени роутер не сможет, остальное работает: %v", err)
}

// adaptiveRouteOff turns off what adaptiveRouteOn turned on, the site names
// included: with nothing left to redirect, they would only cost the router work.
// Apart from them it mirrors cmd/keenetic-xray's own adaptiveRouteOff:
// clearing the REDIRECT rule is best-effort (a failure there shouldn't
// block turning the feature off in config), everything else always
// applies. Also flushes the ipset itself, not just the REDIRECT rule --
// found live (2026-09-15) that without this, "off" left every already-
// confirmed address (individual entries carry up to AdaptiveRoute's own
// OKTTL, 6h by default -- see adaptiveroute.AddIP's doc comment) sitting
// in the set, ready to start redirecting again the instant "on" re-adds
// the rule, even addresses that were false positives. A bare off/on
// toggle silently undid nothing.
//
// Deliberately does NOT also clear the classifier's own persisted state
// the way adaptiveRouteFlush does: while AdaptiveRoute.Enabled is false,
// adaptiveRouteClassifyLoop's ticker branch is a no-op, so a stale
// in-memory belief just sits frozen and harmless until re-enabled -- no
// redirecting happens either way while off. It only matters again once
// switched back on, which is what adaptiveRouteFlush is for.
//
// Unlike l7sniOff it does not restart the daemon for the names: a restart
// has failover start over with the primary. A capture without its rules gets no
// packets and only waits, until the daemon starts anew for some other reason --
// switching on again is one.
func (h *RouterHandler) adaptiveRouteOff(ctx context.Context) (string, error) {
	// The config goes first. The classifier and the periodic repair of the rules
	// read it from disk, and would put back what is taken out below.
	adaptive, names := h.Config.AdaptiveRoute.Enabled, h.Config.L7SNI.Enabled
	h.Config.AdaptiveRoute.Enabled, h.Config.L7SNI.Enabled = false, false
	if err := h.saveConfig(); err != nil {
		h.Config.AdaptiveRoute.Enabled, h.Config.L7SNI.Enabled = adaptive, names
		return "", err
	}
	var warn string
	if keenetic.Available() {
		if err := adaptiveroute.ClearRedirect(ctx); err != nil {
			warn = fmt.Sprintf("\n⚠️ не удалось убрать REDIRECT-правило: %v", err)
		}
		if err := adaptiveroute.Flush(ctx, adaptiveroute.RedirectSetName); err != nil {
			warn += fmt.Sprintf("\n⚠️ не удалось очистить список адресов: %v", err)
		}
		if names {
			warn += clearNameRules(ctx)
		}
	}
	if !h.rebindXray(ctx) && warn == "" {
		// Lower stakes than adaptiveRouteOn's own warning: the REDIRECT
		// rule (what actually diverts traffic) is already cleared above,
		// so nothing reaches xray's dokodemo-door inbound regardless of
		// whether xray itself re-applied. Still worth a note -- xray's
		// own config keeps the now-pointless inbound until it does.
		warn = "\n⚠️ живое применение не удалось (демон не ответил), но редирект уже снят — при желании нажмите ♻️ Рестарт демона, чтобы xray тоже обновил конфиг"
	}
	return "Адаптивная маршрутизация выключена" + warn, nil
}

// adaptiveRouteFlush mirrors cmd/keenetic-xray's own adaptiveRouteFlush
// (SSH `transport adaptive flush`): clears the redirect ipset, deletes
// the classifier's persisted state, and restarts the daemon -- all
// three matter. A bare ipset flush alone left the *running* classifier's
// in-memory state (loaded once, at daemon startup) still believing
// every flushed address was confirmed, so it didn't hurry to re-add
// anything -- confirmed live (2026-09-15) to leave previously-good
// redirects silently unable to recover for as long as each entry's own
// TTL allowed, which read as "nothing loads" even though fresh
// individual addresses were visibly still being caught. Only a real
// restart clears that in-memory state, via restartDaemonDetached -- the
// same safe fire-and-forget pattern daemonRestart already uses, so this
// method's own return value reaches the operator before the init
// script's restart actually kills this process.
//
// The state FILE itself is handled via a marker
// (AdaptiveRouteStatePath+".reset"), not a direct os.Remove here, for a
// second, subtler reason found live (2026-09-16): this process is
// still running its own adaptiveRouteClassifyLoop on another goroutine
// at the moment this method runs, with its own in-memory state
// untouched by deleting the file out from under it. Both that loop's
// periodic save (every 5 minutes) and, more immediately, its shutdown
// save (ctx.Done(), fired moments later by the very restart triggered
// below) write that same still-stale in-memory copy straight back to
// disk -- silently undoing an os.Remove done here for exactly the
// entries it exists to clear. adaptiveRouteClassifyLoop's own startup
// checks for the marker before ever trusting whatever it finds at
// AdaptiveRouteStatePath, which is race-free: by the time that code
// runs, the previous process (and any final save it was going to do)
// is already gone, per Entware's own stop-then-start restart sequence.
func (h *RouterHandler) adaptiveRouteFlush(ctx context.Context) (string, error) {
	if !keenetic.Available() {
		return "", fmt.Errorf("ndmc не найден — адаптивная маршрутизация работает только на роутере Keenetic")
	}
	if err := adaptiveroute.Flush(ctx, adaptiveroute.RedirectSetName); err != nil {
		return "", fmt.Errorf("очистка ipset: %w", err)
	}
	var warn string
	if h.AdaptiveRouteStatePath != "" {
		if err := os.WriteFile(h.AdaptiveRouteStatePath+".reset", nil, 0o644); err != nil {
			warn = fmt.Sprintf("\n⚠️ не удалось пометить состояние классификатора на сброс: %v", err)
		}
	}
	if err := h.restartDaemonDetached(); err != nil {
		warn += fmt.Sprintf("\n⚠️ автоматический перезапуск не удался (%v) — перезапустите вручную: ♻️ Рестарт демона", err)
	}
	return "Список перенаправляемых адресов и состояние классификатора очищены, демон перезапускается…" + warn, nil
}

// adaptiveRouteSetTTL sets how long a confirmed-good destination stays
// redirected without a healthy re-check (AdaptiveRoute.OKTTLHours). No
// rebindXray -- unlike Enabled/Port/LANSubnet, this never touches xray's
// own config or the REDIRECT rule, only the classifier's own tuning, and
// adaptiveRouteClassifyLoop already re-reads it from disk every tick
// (see that loop's own comment), so the change is live within ~500ms.
func (h *RouterHandler) adaptiveRouteSetTTL(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: adrt_ttl <часы>")
	}
	hours, err := strconv.Atoi(args[0])
	if err != nil || hours <= 0 {
		return "", fmt.Errorf("часы должны быть положительным целым числом, получено %q", args[0])
	}
	h.Config.AdaptiveRoute.OKTTLHours = hours
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	return fmt.Sprintf("TTL подтверждённых адресов: %dч", hours), nil
}

// adaptiveRouteSetBlockThreshold sets how many confirmed addresses in
// the same /24 must accumulate before ClrBlockPromote widens the whole
// network into the tunnel at once (AdaptiveRoute.BlockThreshold). Unlike
// adaptiveRouteSetTTL, a non-positive value is valid input, not
// rejected: it disables block-widening entirely, so only the exact
// confirmed address is ever redirected -- see BlockThreshold's own doc
// comment for why a large multi-service provider sharing address space
// makes that a real, useful setting to reach for. Same live-apply and
// no-rebindXray reasoning as adaptiveRouteSetTTL.
func (h *RouterHandler) adaptiveRouteSetBlockThreshold(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: adrt_blockthr <порог>")
	}
	n, err := strconv.Atoi(args[0])
	if err != nil {
		return "", fmt.Errorf("порог должен быть целым числом, получено %q", args[0])
	}
	if n == 0 {
		// AR-08: 0 is ambiguous with "unset" -- EffectiveBlockThreshold
		// treats a stored 0 as "fall back to DefaultBlockThreshold" (the
		// same JSON zero-value problem EffectivePort/EffectiveOKTTL
		// solve the same way), not as "disabled". Saving a literal 0
		// here would report block-widening as off while it silently
		// kept running at the default threshold. -1 is the value the
		// bot's own button already sends for "disabled" and the only
		// one EffectiveBlockThreshold actually honors as such -- accept
		// 0 as the same intent instead of storing a value this system
		// reads differently from what was just told to the operator.
		n = -1
	}
	h.Config.AdaptiveRoute.BlockThreshold = n
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	if n < 0 {
		return "укрупнение блоков отключено — в туннель будут попадать только точные подтверждённые адреса. " +
			"Сети, которые уже добавлены, остаются до конца своего срока (до получаса); убрать их сразу — «🧹 Очистить список»", nil
	}
	return fmt.Sprintf("порог укрупнения блока: %d адресов", n), nil
}

// adaptiveRouteSetCheck switches the direct checks
// (AdaptiveRoute.DisableDirectCheck), live like the settings around it.
func (h *RouterHandler) adaptiveRouteSetCheck(args []string) (string, error) {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return "", fmt.Errorf("usage: adrt_check <on|off>")
	}
	h.Config.AdaptiveRoute.DisableDirectCheck = args[0] == "off"
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	return h.Config.AdaptiveRoute.DirectCheckRU(), nil
}

// adaptiveNamesMaxRows caps the list of remembered sites, which goes into one
// message.
const adaptiveNamesMaxRows = 60

// adaptiveRouteNames switches the memory for sites (AdaptiveRoute.DisableNames),
// live like the settings around it, or lists what is in it.
func (h *RouterHandler) adaptiveRouteNames(args []string) (string, error) {
	switch {
	case len(args) == 0:
		return adaptiveNamesText(h.Config.AdaptiveRoute, adaptiveroute.KnownSites(), time.Now()), nil
	case len(args) > 1 || (args[0] != "on" && args[0] != "off"):
		return "", fmt.Errorf("usage: adrt_names [on|off]")
	}
	h.Config.AdaptiveRoute.DisableNames = args[0] == "off"
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	return h.Config.AdaptiveRoute.NamesRU(), nil
}

func adaptiveNamesText(a config.AdaptiveRouteConfig, sites []adaptiveroute.KnownSite, now time.Time) string {
	if a.DisableNames {
		return a.NamesRU()
	}
	if len(sites) == 0 {
		return "Пока ни одного: роутер запоминает сайт, когда сам убедился, что напрямую тот не открывается."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Напрямую не открываются: %d. Какой бы адрес им ни дали, он сразу уходит в туннель. "+
		"Сайт, который неделю не подтверждался, роутер забывает.\n", len(sites))
	for i, s := range sites {
		if i == adaptiveNamesMaxRows {
			fmt.Fprintf(&b, "\n…и ещё %d", len(sites)-i)
			break
		}
		fmt.Fprintf(&b, "\n%s · проверен %s назад", s.Name, adaptiveroute.FormatLeft(now.Sub(s.Proven)))
	}
	return b.String()
}

// adaptiveRouteSetKnownRangeWidth caps how wide a promoted block may
// become when it matches a real provider CIDR
// (AdaptiveRoute.KnownRangeMaxWidthBits -- classifier.Config's own
// KnownRangeMinPrefixBits, "min prefix bits" and "max width" naming the
// same knob from opposite ends). Independent of adaptiveRouteSetBlock
// Threshold: that one is whether widening happens at all; this one is
// how far it's allowed to go when it does -- narrowing it doesn't
// disable widening, it just makes a known-range match less likely to
// qualify (see the field's own doc comment for why there's no separate
// "exact IP only" value here: that's BlockThreshold's job). Unlike
// SetBlockThreshold, an out-of-range value is rejected outright rather
// than accepted as a sentinel -- there's no meaningful "disabled" state
// to alias onto. Same live-apply, no-rebindXray reasoning as
// adaptiveRouteSetTTL/SetBlockThreshold.
func (h *RouterHandler) adaptiveRouteSetKnownRangeWidth(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: adrt_kwid <бит>")
	}
	n, err := strconv.Atoi(args[0])
	if err != nil || n < 1 || n > 32 {
		return "", fmt.Errorf("ширина должна быть числом от 1 до 32 (длина префикса сети), получено %q", args[0])
	}
	h.Config.AdaptiveRoute.KnownRangeMaxWidthBits = n
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	return fmt.Sprintf("потолок расширения блока: /%d (шире не расширит, даже если сработает укрупнение)", n), nil
}
