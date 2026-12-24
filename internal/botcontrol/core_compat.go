package botcontrol

import (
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

// agentTooOldForCore is what to tell the operator instead of sending the router
// onto one of the tags in args, or "" when nothing is known to be wrong with
// it. An agent whose version is not a release tag (never heard from, a dev
// build) is given the benefit of the doubt.
func (b *TelegramBot) agentTooOldForCore(routerID string, args []string) string {
	agent := ""
	for _, r := range b.Store.Routers() {
		if r.ID == routerID {
			agent = agentVersionFromStatus(r.LastStatus)
		}
	}
	if !updatecheck.IsVersion(agent) || updatecheck.CompareVersions(agent, flatConfigAgent) >= 0 {
		return ""
	}
	for _, tag := range args {
		if updatecheck.IsVersion(tag) && updatecheck.CompareVersions(tag, flatOnlyCore) >= 0 {
			return fmt.Sprintf("ядру xray %s нужен keenetic-xray %s или новее, а на роутере %s: со старой программой туннель на этом ядре не поднимется. Сначала обновите программу на роутере, потом ядро.",
				tag, flatConfigAgent, agent)
		}
	}
	return ""
}

// coreRefusedMessage is the Russian text of a refused core.
func coreRefusedMessage(e *xraycore.ConfigRefusedError) error {
	return fmt.Errorf("ядро %s не принимает конфиг, который пишет эта версия keenetic-xray, поэтому я его не поставил — прежнее ядро на месте. Возможно, сначала нужно обновить программу на роутере. Ответ ядра: %w", e.Core, e.Err)
}

// coreFlavor is the build of tag ("" = the default) to fetch for a router that
// prefers flavor: that one, or lite where superlite cannot serve -- note then
// says why, as a line to end the answer with. Holding on to superlite there
// would leave the router without core updates: a build that does not exist
// cannot be fetched, and one that refuses the config is not kept.
func (h *RouterHandler) coreFlavor(tag, flavor string) (fetch, note string) {
	if flavor != xraycore.FlavorSuperlite {
		return flavor, ""
	}
	if why := h.superliteObstacle(tag); why != "" {
		return xraycore.FlavorLite, "\n⚠️ Вместо супер-лёгкого ядра — облегчённое: " + why
	}
	return flavor, ""
}

// superliteObstacle says why the superlite build of tag cannot serve this
// router, or "" when it can.
func (h *RouterHandler) superliteObstacle(tag string) string {
	if xraycore.NearestFlavor(tag, xraycore.FlavorSuperlite) != xraycore.FlavorSuperlite {
		return fmt.Sprintf("супер-лёгкой сборки %s нет, они есть начиная с %s", tag, xraycore.SuperliteSince)
	}
	lacks, profile := h.Config.SuperliteBlocker()
	switch lacks {
	case "":
		return ""
	case config.SuperliteNoWG:
		return "в супер-лёгком нет WG-транспорта, а здесь он включён"
	case config.SuperliteNoTun:
		return "в супер-лёгком нет TUN-транспорта, а здесь он включён"
	case config.SuperliteNoECH:
		lacks = "поиска ключа ECH в DNS"
	}
	return fmt.Sprintf("в супер-лёгком нет %s, а это нужно активному профилю «%s»", lacks, profile)
}
