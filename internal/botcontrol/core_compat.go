package botcontrol

import (
	"cmp"
	"errors"
	"fmt"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// flatOnlyCore is the first xray-core that refuses the nested outbound settings
// ("vnext", "servers") every agent before flatConfigAgent writes. Such an agent
// would lose its tunnel on that core, and it is also too old to try the core on
// its own config before the swap (failover.CoreAccepts came in the same
// release) -- so the control server, which knows both versions, is the only one
// left to stop it.
const (
	flatOnlyCore    = "v26.12.22"
	flatConfigAgent = "v0.32.123"
)

// coreChoiceAgent is the first agent that knows the superlite flavor and has
// v26.12.22 for its default core. For an older one the previous default,
// v26.11.9, still is "stable", so a router cannot be kept on it from here.
const coreChoiceAgent = "v0.32.127"

// superliteWGAgent is the first agent that lets the superlite core run the
// WireGuard transport and replaces the build that could not.
const superliteWGAgent = "v0.32.128"

// agentVersion is the version the router reported last, "" when that is not
// known or not a release (never heard from, a dev build).
func (b *TelegramBot) agentVersion(routerID string) string {
	for _, r := range b.Store.Routers() {
		if r.ID == routerID {
			if v := agentVersionFromStatus(r.LastStatus); updatecheck.IsVersion(v) {
				return v
			}
		}
	}
	return ""
}

// olderAgent reports whether agent is known to be older than version. One that
// is not known is given the benefit of the doubt.
func olderAgent(agent, version string) bool {
	return agent != "" && updatecheck.CompareVersions(agent, version) < 0
}

// agentTooOldForCore is what to tell the operator instead of sending the router
// the update_core command with args, or "" when nothing is known to be wrong
// with it.
func (b *TelegramBot) agentTooOldForCore(routerID string, args []string) string {
	agent := b.agentVersion(routerID)
	for _, a := range args {
		switch {
		case a == xraycore.FlavorSuperlite && olderAgent(agent, coreChoiceAgent):
			return fmt.Sprintf("супер-лёгкое ядро знает только keenetic-xray %s и новее, а на роутере %s. Сначала обновите программу на роутере, потом ядро.",
				coreChoiceAgent, agent)
		case updatecheck.IsVersion(a) && updatecheck.CompareVersions(a, flatOnlyCore) >= 0 && olderAgent(agent, flatConfigAgent):
			return fmt.Sprintf("ядру xray %s нужен keenetic-xray %s или новее, а на роутере %s: со старой программой туннель на этом ядре не поднимется. Сначала обновите программу на роутере, потом ядро.",
				a, flatConfigAgent, agent)
		}
	}
	return ""
}

// coreRefusedMessage is the Russian text of a refused core.
func coreRefusedMessage(e *xraycore.ConfigRefusedError) error {
	return fmt.Errorf("ядро %s не принимает конфиг, который пишет эта версия keenetic-xray, поэтому я его не поставил — прежнее ядро на месте. Возможно, сначала нужно обновить программу на роутере. Ответ ядра: %w", e.Core, e.Err)
}

// coreFlavor is FlavorToFetch for this router; note is the reason as a line to
// end the answer with.
func (h *RouterHandler) coreFlavor(tag, flavor string) (fetch, note string) {
	fetch, why := FlavorToFetch(h.Config, h.XrayBinary, tag, flavor)
	if why != "" {
		note = "\n⚠️ Вместо супер-лёгкого ядра — облегчённое: " + why
	}
	return fetch, note
}

// FlavorToFetch is the build of tag ("" = the default) for a router that prefers
// flavor and has the core at bin: that one, or lite where superlite cannot
// serve, and then why. Holding on to superlite there would leave the router
// without core updates: a build that does not exist cannot be fetched, and one
// that refuses the config is not kept. No preference means that a small core
// stays small (xraycore.Ensure), so there it is the installed one that counts.
func FlavorToFetch(cfg *config.Config, bin, tag, flavor string) (fetch, why string) {
	if flavor == xraycore.FlavorSuperlite || (flavor == "" && isSuperlite(bin)) {
		if why := SuperliteObstacle(cfg, tag); why != "" {
			return xraycore.FlavorLite, why
		}
	}
	return flavor, ""
}

// SuperliteObstacle says why the superlite build of tag ("" = the default)
// cannot run cfg, or "" when it can. Like the rest of this file it is shared
// with the CLI and the setup wizard, which say the same things.
func SuperliteObstacle(cfg *config.Config, tag string) string {
	if xraycore.NearestFlavor(tag, xraycore.FlavorSuperlite) != xraycore.FlavorSuperlite {
		return fmt.Sprintf("супер-лёгкой сборки %s нет, они есть начиная с %s", tag, xraycore.SuperliteSince)
	}
	lacks, profile := cfg.SuperliteBlocker()
	switch lacks {
	case "":
		return ""
	case config.SuperliteNoTun:
		return fmt.Sprintf("в супер-лёгком ядре нет %s, а здесь он включён", lacksName(lacks))
	}
	return fmt.Sprintf("в супер-лёгком ядре нет %s, а это нужно активному профилю «%s»", lacksName(lacks), profile)
}

// SmallerFlavors are the builds of tag ("" = the default) that run cfg as well as
// the full one does, the bigger first: what to take where nobody has named a
// build and the flash has no room for the full one (xraycore.Options.Smaller).
func SmallerFlavors(cfg *config.Config, tag string) []string {
	if SuperliteObstacle(cfg, tag) != "" {
		return []string{xraycore.FlavorLite}
	}
	return []string{xraycore.FlavorLite, xraycore.FlavorSuperlite}
}

// SteppedDown says that there was no room for the build from ("" is the full one)
// and to is taken instead.
func SteppedDown(from, to string, why *xraycore.FlashTightError) string {
	return fmt.Sprintf("%s ядро не поместится (%s), вместо него — %s", flavorLabel(cmp.Or(from, xraycore.FlavorFull)), roomFor(why), flavorLabel(to))
}

// CoreTooBig is the Russian text of a core that the flash has no room for, nil
// for any other error.
func CoreTooBig(err error) error {
	var tight *xraycore.FlashTightError
	if !errors.As(err, &tight) || !tight.TooBig {
		return nil
	}
	return fmt.Errorf("это ядро сюда не поместится: %s. Возьмите ядро поменьше или освободите место", roomFor(tight))
}

// CoreTrouble is the Russian text of a core that this router is too small for: the
// flash has no room for it, or there was not enough RAM to start it. nil for any
// other error.
func CoreTrouble(err error) error {
	if errors.Is(err, xraycore.ErrCheckInconclusive) {
		return fmt.Errorf("не удалось проверить совместимость ядра, повторите попытку: %w", err)
	}
	var noMemory *xraycore.NoMemoryError
	if !errors.As(err, &noMemory) {
		return CoreTooBig(err)
	}
	free := ""
	if noMemory.Free > 0 {
		free = fmt.Sprintf(" (свободно %d МБ)", noMemory.Free>>20)
	}
	return fmt.Errorf("ядро скачалось, но роутеру не хватило оперативной памяти его запустить%s. Перезагрузите роутер и попробуйте ещё раз, а если не поможет, возьмите ядро поменьше", free)
}

func roomFor(t *xraycore.FlashTightError) string {
	return fmt.Sprintf("с запасом нужно %.1f МБ, а на %s найдётся %.1f", float64(t.Need)/(1<<20), t.Dir, float64(t.Free)/(1<<20))
}

// SuperliteRefuses is the reason not to switch on something the superlite core
// has no code for, when that is the core at bin. lacks names it the way
// config.Profile.SuperliteLacks does; "" is nothing to object to.
func SuperliteRefuses(bin, lacks string) error {
	if lacks == "" || !isSuperlite(bin) {
		return nil
	}
	if lacks != config.SuperliteNoWG {
		return fmt.Errorf("на роутере супер-лёгкое ядро xray, а в нём нет %s. Сначала %s", lacksName(lacks), leaveSuperlite)
	}
	// Every update of this program replaces the build that has none
	// (xraycore.Ensure), so where it is still in place the download has failed.
	if line, err := xraycore.CachedVersion(bin); err == nil && xraycore.FirstSuperlite(line) {
		return errors.New("на роутере первая сборка супер-лёгкого ядра xray, в ней ещё не было WG-транспорта. Сначала обновите ядро: 🧩 Ядро xray → 🎈 Супер-лёгкое в боте или keenetic-xray internal ensure-xray-core --flavor=superlite")
	}
	return nil
}

// SuperliteTrouble says that the core at bin is superlite and cannot run cfg any
// more, or "": a subscription refresh changes what a server needs without
// asking anybody.
func SuperliteTrouble(cfg *config.Config, bin string) string {
	why := SuperliteObstacle(cfg, "")
	if why == "" || !isSuperlite(bin) {
		return ""
	}
	return why + ". Туннель на нём не поднимется, " + leaveSuperlite
}

const leaveSuperlite = "смените ядро на облегчённое: 🧩 Ядро xray → 🪶 Облегчённое в боте или keenetic-xray internal ensure-xray-core --flavor=lite"

func isSuperlite(bin string) bool {
	line, err := xraycore.CachedVersion(bin)
	return err == nil && xraycore.FlavorOf(line) == xraycore.FlavorSuperlite
}

func lacksName(lacks string) string {
	switch lacks {
	case config.SuperliteNoTun:
		return "TUN-транспорта"
	case config.SuperliteNoECH:
		return "поиска ключа ECH в DNS"
	}
	return lacks
}
