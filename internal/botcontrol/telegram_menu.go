package botcontrol

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// This file is the inline-keyboard UX: a main menu, a router list, and a
// per-router card whose buttons enqueue commands and edit the same
// message in place with the result. Callback data is a short "kind:arg"
// string routed by handleCallback; every screen is reachable by text
// command too (see dispatch), the keyboard is just faster.

func mainMenuText() string { return "Меню управления роутерами." }

func mainMenuKB() inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "📡 Роутеры", CallbackData: "routers"}},
		{{Text: "➕ Добавить роутер", CallbackData: "add"}},
		{{Text: "⬆️ Обновить сервер", CallbackData: "svup"}, {Text: "💾 Копия настроек", CallbackData: "cpy"}},
		{{Text: "❔ Справка", CallbackData: "help"}},
	}}
}

func backKB(to string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{{{Text: "⬅️ Назад", CallbackData: to}}}}
}

func (b *TelegramBot) routersListKB() inlineKeyboard {
	rows := [][]inlineButton{}
	for _, r := range b.Store.Routers() {
		label := r.ID
		if r.Name != "" {
			label = r.Name
		}
		rows = append(rows, []inlineButton{{Text: routerDot(r.LastPollAt) + " " + label, CallbackData: "router:" + r.ID}})
	}
	rows = append(rows, []inlineButton{
		{Text: "➕ Добавить", CallbackData: "add"},
		{Text: "🏠 Меню", CallbackData: "menu"},
	})
	return inlineKeyboard{InlineKeyboard: rows}
}

func routerCardKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "📊 Статус", CallbackData: "act:status:" + id}, {Text: "🩺 Doctor", CallbackData: "act:doctor:" + id}},
		{{Text: "📜 Логи", CallbackData: "act:logs:" + id}, {Text: "🧾 Диагностика", CallbackData: "diagf:" + id}},
		{{Text: "⬆️ primary", CallbackData: "act:sw_pri:" + id}, {Text: "⬇️ backup", CallbackData: "act:sw_bak:" + id}},
		{{Text: "🔗 Источники", CallbackData: "srcm:" + id}, {Text: "🐕 Вотчдог", CallbackData: "wdm:" + id}, {Text: "🔌 RCI", CallbackData: "rcim:" + id}},
		{{Text: "⚙️ Порты и транспорт", CallbackData: "ptm:" + id}, {Text: "🧩 Ядро xray", CallbackData: "corem:" + id}},
		{{Text: "📍 Маршруты", CallbackData: "rtm:" + id}, {Text: "🧩 Дополнения", CallbackData: "adnm:" + id}},
		{{Text: "🎯 Адаптивная маршрутизация", CallbackData: "adrt:" + id}},
		{{Text: "🔐 MCP", CallbackData: "mcp:menu:" + id}},
		{{Text: "🔄 Обновить подписку", CallbackData: "act:sub_refresh:" + id}, {Text: "♻️ Рестарт демона", CallbackData: "act:restart:" + id}},
		{{Text: "🔁 Обновить агент", CallbackData: "upd:" + id}, {Text: "✏️ Переименовать", CallbackData: "rename:" + id}},
		{{Text: "📦 Установка агента", CallbackData: "install:" + id}, {Text: "🗑 Удалить роутер", CallbackData: "del:" + id}},
		{{Text: "🔄 Обновить", CallbackData: "router:" + id}, {Text: "⬅️ Роутеры", CallbackData: "routers"}, {Text: "🏠 Меню", CallbackData: "menu"}},
	}}
}

func deleteConfirmKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "🗑 Да, удалить", CallbackData: "delyes:" + id}},
		{{Text: "↩️ Отмена", CallbackData: "router:" + id}},
	}}
}

func updateConfirmKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "🔁 Да, обновить агент", CallbackData: "updyes:" + id}},
		{{Text: "↩️ Отмена", CallbackData: "router:" + id}},
	}}
}

// serverUpdateStuck is what the chat reads when systemd has left the request alone.
const serverUpdateStuck = "⚠️ Обновление сервера не началось: за минуту запрос никто не забрал, я его снял. " +
	"Либо ещё идёт прошлое обновление, либо на сервере не работает служба, которая его запускает.\n\n" +
	"Проверить на сервере:\nsystemctl status keenetic-xray-control-server-update.path\n\n" +
	"Обновить вручную (службу это тоже чинит):\n" +
	"curl -fsSL https://raw.githubusercontent.com/kuzzrus/keenetic-xray-go/main/server-install.sh | sudo sh"

// serverUpdateWait is how long systemd gets to pick a request up. It does at once,
// unless the update before is still running.
func (b *TelegramBot) serverUpdateWait() time.Duration {
	if b.updateWait > 0 {
		return b.updateWait
	}
	return time.Minute
}

// triggerServerUpdate touches the file the systemd .path unit watches.
// The root oneshot it fires re-runs server-install.sh; the control-server
// process is restarted out from under this one, so there's no result to
// report back beyond "queued". The rest is up to the next process
// (ServerStarted), which is told what chat to answer. A request that nobody has
// picked up after serverUpdateWait is withdrawn and reported here.
func (b *TelegramBot) triggerServerUpdate(chatID int64) string {
	if b.SelfUpdatePath == "" {
		return "самообновление сервера не настроено (нужен server-install.sh начиная с v0.4.4)"
	}
	by := b.SelfUpdatePath + serverUpdateBy
	_ = os.WriteFile(by, []byte(strconv.FormatInt(chatID, 10)), 0o644) // best-effort: a newer version is announced without it
	if err := os.WriteFile(b.SelfUpdatePath, []byte("update\n"), 0o644); err != nil {
		_ = os.Remove(by)
		return "не удалось запросить обновление: " + err.Error()
	}
	b.inBackground(chatID, func() {
		time.Sleep(b.serverUpdateWait())
		if os.Remove(b.SelfUpdatePath) == nil { // or it would start some day, unasked
			b.announce(serverUpdateStuck, inlineKeyboard{}, chatID)
		}
	})
	return "⬆️ обновление сервера запущено — переустановка и рестарт через несколько секунд.\nПосле него бот напишет сюда и предложит обновить агенты на роутерах."
}

func sourcesScreenText(id string) string {
	return "🔗 Источники " + id + "\n\n" +
		"Задай, откуда брать профиль для каждого слота — можно из разных ссылок или подписок.\n" +
		"Переключить основной/резервный среди уже загруженных профилей: /profile_list " + id + ", затем /sub_setprimary или /sub_setbackup."
}

func sourcesScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "⬆️ Основная", CallbackData: "srcp:" + id}, {Text: "⬇️ Резервная", CallbackData: "srcb:" + id}},
		{{Text: "⬅️ Назад", CallbackData: "router:" + id}},
	}}
}

func rciScreenText(id string) string {
	return "🔌 RCI " + id + "\n\n" +
		"RCI — локальный JSON-API Keenetic. Включённый, он даёт агенту читать конфиг роутера через API, " +
		"а не через ndmc: страховка для прошивок, где Entware отрезан от ndmc. Записи всё равно идут через ndmc. " +
		"По умолчанию выключен, и без нужды включать его незачем.\n\n" +
		"KeeneticOS 5.2 пускает в RCI только с токеном доступа: " + rciTokenHowTo + ". " +
		"Токен показывается один раз — скопируй его и пришли через 🔑 Ввести токен. " +
		"Он даёт права администратора, поэтому сообщение с ним бот сразу удалит из чата; " +
		"на роутере токен лежит в config.json (права 0600) и ни в одном ответе не показывается.\n\n" +
		"Состояние — 📊 Статус."
}

func rciScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "📊 Статус", CallbackData: "act:rci_show:" + id}},
		{{Text: "✅ Включить", CallbackData: "act:rci_on:" + id}, {Text: "⛔ Выключить", CallbackData: "act:rci_off:" + id}},
		{{Text: "🔑 Ввести токен", CallbackData: "rcitok:" + id}, {Text: "🧹 Удалить токен", CallbackData: "rcitokdel:" + id}},
		{{Text: "⬅️ Назад", CallbackData: "router:" + id}},
	}}
}

func watchdogScreenText(id string) string {
	return "🐕 Вотчдог " + id + "\n\n" +
		"Раз в пару минут проверяет, что демон жив, и перезапускает его, если нет -- " +
		"rc.func сам по себе упавший процесс не поднимает."
}

func watchdogScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "📊 Статус", CallbackData: "act:wd_show:" + id}, {Text: "📜 Лог", CallbackData: "act:wd_log:" + id}},
		{{Text: "✅ Включить", CallbackData: "act:wd_enable:" + id}, {Text: "⛔ Выключить", CallbackData: "act:wd_disable:" + id}},
		{{Text: "⬅️ Назад", CallbackData: "router:" + id}},
	}}
}

func portsTransportScreenText(id string) string {
	return "⚙️ Порты и транспорт " + id + "\n\n" +
		"SOCKS5 и HTTP можно выключать по отдельности. Xray закроет порт и запомнит его номер. Оставь один вход для проверок связи и обновлений.\n\n" +
		"Если Proxy использует SOCKS5, сначала включи HTTP и нажми «Proxy → HTTP». Затем выбери «SOCKS5 выкл». Для отключения HTTP сделай наоборот.\n\n" +
		"Перед отключением WG перенеси его маршруты и политики на другой интерфейс. Если транспорт занят или роутер не ответил, бот отменит отключение.\n\n" +
		"• Порты — сменить номера локальных входов SOCKS/HTTP.\n" +
		"• Proxy → SOCKS5 / HTTP — выбрать протокол интерфейса Keenetic.\n" +
		"• Интерфейс — Proxy0 (по умолчанию), Proxy1, Proxy2 …\n\n" +
		"📶 MSS-клампинг. Устройство в LAN согласует MSS ~1460 под MTU роутера 1500, " +
		"но такие полноразмерные пакеты не влезают в туннель Proxy0 → xray → xhttp/reality. " +
		"Получается «чёрная дыра» PMTU: крупные загрузки и видео (Reels, Shorts) залипают на ~20 секунд, " +
		"иногда до чёрного экрана. Клампинг прописывает роутеру правило iptables, которое режет MSS " +
		"проходящего трафика до безопасного значения.\n" +
		"Работает только пока Proxy0 включён; при выключении Proxy0 правило снимается. " +
		"iptables ставится через opkg, если его нет. Прошивка иногда сбрасывает правило при переконфигурации " +
		"файрвола — демон раз в 2 минуты проверяет и возвращает его.\n" +
		"Авто = 1360. 1400 — мягче; 1280 — с запасом, если залипания возвращаются; Выкл — как было.\n\n" +
		"Текущие значения — в 📊 Показать."
}

func portsTransportScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "✏️ Порты SOCKS/HTTP", CallbackData: "ptwiz:" + id}},
		{{Text: "✅ SOCKS5 вкл", CallbackData: "ptin:" + id + ":socks5:on"}, {Text: "⛔ SOCKS5 выкл", CallbackData: "ptin:" + id + ":socks5:off"}},
		{{Text: "✅ HTTP вкл", CallbackData: "ptin:" + id + ":http:on"}, {Text: "⛔ HTTP выкл", CallbackData: "ptin:" + id + ":http:off"}},
		{{Text: "✅ WG вкл", CallbackData: "act:wg_on:" + id}, {Text: "⛔ WG выкл", CallbackData: "act:wg_off:" + id}},
		{{Text: "Proxy → SOCKS5", CallbackData: "ptpr:" + id + ":socks5"}, {Text: "Proxy → HTTP", CallbackData: "ptpr:" + id + ":http"}},
		{{Text: "✏️ Интерфейс Keenetic", CallbackData: "ptif:" + id}},
		{{Text: "📶 MSS: Авто", CallbackData: "ptmss:" + id + ":auto"}, {Text: "1400", CallbackData: "ptmss:" + id + ":1400"}},
		{{Text: "1280", CallbackData: "ptmss:" + id + ":1280"}, {Text: "MSS: Выкл", CallbackData: "ptmss:" + id + ":off"}},
		{{Text: "🔌 Подробнее о WG", CallbackData: "wgt:" + id}, {Text: "🧭 DNS", CallbackData: "dnsm:" + id}},
		{{Text: "🕳 TUN-транспорт (эксперим.)", CallbackData: "tunt:" + id}},
		{{Text: "📊 Показать", CallbackData: "act:proxy0_show:" + id}, {Text: "⬅️ Назад", CallbackData: "router:" + id}},
	}}
}

func wgTransportScreenText(id string) string {
	return "🔌 WG-транспорт " + id + "\n\n" +
		"Ставит на роутере интерфейс WireGuard, который заворачивает выбранный LAN-трафик " +
		"в локальный xray (в Entware) в обход Proxy0/SOCKS: LAN → WireguardN → xray → туннель. " +
		"Работает вместе с Proxy0 — что гнать в WG, выбираешь в 📍 Маршруты (интерфейс списка) " +
		"или политикой Keenetic.\n\n" +
		"Ключи (X25519) и PSK генерятся сами, приватные лежат в config.json. " +
		"Интерфейс берётся первый свободный (Wireguard4…), метка `keenetic-xray-wg` — " +
		"твои ручные WG-туннели не трогаются. У интерфейса свой MTU 1280 и встроенный клампинг MSS, " +
		"так что видео здесь не залипает.\n\n" +
		"Сначала сними с WG маршруты и политики. Состояние — 📊 Показать."
}

func wgTransportScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "✅ Включить", CallbackData: "act:wg_on:" + id}, {Text: "⛔ Выключить", CallbackData: "act:wg_off:" + id}},
		{{Text: "📊 Показать", CallbackData: "act:wg_show:" + id}, {Text: "⬅️ Назад", CallbackData: "ptm:" + id}},
	}}
}

func tunTransportScreenText(id string) string {
	return "🕳 TUN-транспорт " + id + " (экспериментальный)\n\n" +
		"Ставит на роутере интерфейс OpkgTunN, к которому xray подключается своим tun-инбаундом: " +
		"LAN → OpkgTunN → xray → туннель. Без SOCKS-хопа, без инкапсуляции и без отдельного процесса. " +
		"Работает вместе с Proxy0 и WG — что гнать сюда, выбираешь в 📍 Маршруты (интерфейс списка, " +
		"кнопка OpkgTun0) или политикой Keenetic.\n\n" +
		"Главное отличие: он умеет «выключаться». У интерфейса есть несущая, только пока xray держит " +
		"устройство, и Keenetic сам снимает маршруты через него примерно за секунду после остановки xray " +
		"(возвращает через 2–3 с после старта) — трафик по спискам идёт напрямую к провайдеру, а не в " +
		"чёрную дыру. Ping-check для этого не нужен.\n\n" +
		"Интерфейс берётся первый свободный (OpkgTun0…), метка `keenetic-xray-tun` — чужие OpkgTun " +
		"(AmneziaWG-go и т. п.) не трогаются. Если xray не может поднять инбаунд и падает, демон после " +
		"трёх падений снимает его сам и пишет сюда.\n\n" +
		"Скорость зависит от ядра xray. С v26.10.21 и новее (свой TCP/IP-стек вместо gVisor) на двухъядерном " +
		"роутере получилось 250+ Мбит/с; такое ядро теперь и стоит по умолчанию (" + xraycore.DefaultTag + "). На старых " +
		"ядрах (v26.9.30 и раньше, если закреплены вручную) один поток даёт ~55 Мбит/с, четыре ~80 (Proxy0 — около 170): " +
		"для списков сервисов хватает, большие закачки там лучше оставить Proxy0. Вернуться на актуальное ядро — " +
		"🧩 Ядро xray → ✅ Стабильное.\n\n" +
		"⚠️ Не гони через него адрес самого VLESS-сервера — xray ходит по тому же маршруту, что и все.\n" +
		"Перед отключением перенеси маршруты и политики на другой интерфейс. Состояние, счётчики пакетов и несущая — 📊 Показать."
}

func tunTransportScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "✅ Включить", CallbackData: "act:tun_on:" + id}, {Text: "⛔ Выключить", CallbackData: "act:tun_off:" + id}},
		{{Text: "📊 Показать", CallbackData: "act:tun_show:" + id}, {Text: "⬅️ Назад", CallbackData: "ptm:" + id}},
	}}
}

// livePrereleaseTag returns the newest xray-core tag this project has
// actually mirrored and could serve right now -- live from GitHub via
// b.UpdateChecker -- so the offer doesn't lag behind whatever
// xraycore.PrereleaseTag happened to be compiled into this particular
// control-server build (that pin only updates when the control server
// itself is redeployed, while a new tag can be mirrored at any time).
// Falls back to the compiled xraycore.PrereleaseTag when there's no
// checker configured, the live check fails (GitHub unreachable or
// rate-limited) or times out, or nothing mirrored is actually newer
// than the stable pin -- so the screen never breaks or goes blank over
// this, worst case it's exactly as stale as before this existed.
func (b *TelegramBot) livePrereleaseTag(ctx context.Context) string {
	if b.UpdateChecker != nil {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		tag, err := b.UpdateChecker.LatestXrayCoreTag(cctx)
		cancel()
		if err == nil && tag != "" && updatecheck.CompareVersions(tag, xraycore.DefaultTag) > 0 {
			return tag
		}
	}
	return xraycore.PrereleaseTag
}

// coreScreenText and coreScreenKB offer a router two versions (and a prerelease,
// when there is one: pre) and three builds of each. agent is the version of the
// program on the router, "" when not known: one from before coreChoiceAgent has
// another "stable" and knows neither superlite nor a previous version to go back
// to, so it is not offered what it cannot do.
func coreScreenText(id, pre, agent string) string {
	older := olderAgent(agent, coreChoiceAgent)
	s := "🧩 Ядро xray " + id + "\n\n" +
		"Ставит на роутер одну из наших сборок xray-core и перезапускает xray. " +
		"Сборка скачивается во временный файл и проверяется до подмены: битой закачкой рабочее ядро не затрётся. " +
		"Что стоит сейчас — в 📊 Статус.\n\n"
	if older {
		s += "⚠️ На роутере keenetic-xray " + agent + ". Чтобы выбирать ядро " + xraycore.DefaultTag +
			" и супер-лёгкое, сначала обновите программу (🔁 Обновить агент).\n\n" +
			"✅ Стабильное — то, что ставит по умолчанию программа на роутере.\n"
	} else {
		s += "✅ Стабильное — " + xraycore.DefaultTag + ", по умолчанию.\n" +
			"↩️ Прежнее — " + xraycore.PreviousTag + ": для ссылок, которые на новом не заработали. " +
			"Роутер останется на нём и после обновлений, пока не нажмёте «Стабильное».\n"
	}
	if pre != "" {
		s += "🧪 " + pre + " — пререлиз upstream: новее, но менее обкатан.\n"
	}
	s += "\n🧱 Полное — всё, что умеет программа.\n" +
		"🪶 Облегчённое — умеет то же самое, но на две пятых меньше по флеш-памяти и оперативке."
	if !older {
		s += "\n🎈 Супер-лёгкое — вдвое с лишним меньше полного, но только VLESS (TCP и XHTTP, с REALITY, TLS или без) " +
			"и NaiveProxy: без WebSocket, gRPC, AmneziaWG и TUN-транспорта. Есть начиная с " + xraycore.SuperliteSince +
			"; роутеру, которому не подойдёт, не поставится. "
		if olderAgent(agent, superliteWGAgent) {
			s += "WG-транспорт на нём работает с keenetic-xray " + superliteWGAgent + ", а на роутере " + agent + ": сначала обновите программу."
		} else {
			s += "WG-транспорт на нём работает."
		}
	}
	return s
}

func coreScreenKB(id, pre, agent string) inlineKeyboard {
	older := olderAgent(agent, coreChoiceAgent)
	rows := [][]inlineButton{
		{{Text: "⬆️ Переустановить текущий пин", CallbackData: "coreup:" + id}},
	}
	if pre != "" {
		rows = append(rows, []inlineButton{{Text: "🧪 Пререлиз " + pre, CallbackData: "corepre:" + id + ":" + pre}})
	}
	if older {
		rows = append(rows, []inlineButton{{Text: "✅ Стабильное", CallbackData: "corestable:" + id}})
	} else {
		rows = append(rows,
			[]inlineButton{{Text: "✅ Стабильное " + xraycore.DefaultTag, CallbackData: "corestable:" + id}},
			[]inlineButton{{Text: "↩️ Прежнее " + xraycore.PreviousTag, CallbackData: "coreprev:" + id}},
		)
	}
	rows = append(rows, []inlineButton{
		{Text: "🧱 Полное", CallbackData: "corefull:" + id},
		{Text: "🪶 Облегчённое", CallbackData: "corelite:" + id},
	})
	if !older {
		rows = append(rows, []inlineButton{{Text: "🎈 Супер-лёгкое", CallbackData: "coresuper:" + id}})
	}
	rows = append(rows, []inlineButton{{Text: "⬅️ Назад", CallbackData: "router:" + id}})
	return inlineKeyboard{InlineKeyboard: rows}
}

// enqueueCore queues update_core for a button of the core screen, unless the
// program on the router is too old for what the button asks for.
func (b *TelegramBot) enqueueCore(ctx context.Context, cb tgCallbackQuery, id, arg string) {
	if why := b.agentTooOldForCore(id, []string{arg}); why != "" {
		b.editCB(ctx, cb, b.routerCardText(id)+"\n\n⚠️ "+why, routerCardKB(id))
		return
	}
	b.enqueueCardArgs(ctx, cb, id, ActionUpdateCore, []string{arg})
}

// callbackAction maps a router-card button name to a Store command
// action. Only parameterless commands are on the keyboard; the ones that
// need an argument (sub_seturl, sub_setprimary/backup) stay text-only.
func callbackAction(name string) string {
	switch name {
	case "status":
		return ActionStatus
	case "doctor":
		return ActionDoctor
	case "sw_pri":
		return ActionSwitchPrimary
	case "sw_bak":
		return ActionSwitchBackup
	case "sub_refresh":
		return ActionSubRefresh
	case "proxy0_show":
		return ActionProxy0Show
	case "routes_list":
		return ActionRoutesList
	case "restart":
		return ActionDaemonRestart
	case "self_update":
		return ActionSelfUpdate
	case "wg_show":
		return ActionWGTransportShow
	case "wg_on":
		return ActionWGTransportOn
	case "wg_off":
		return ActionWGTransportOff
	case "tun_show":
		return ActionTunTransportShow
	case "tun_on":
		return ActionTunTransportOn
	case "tun_off":
		return ActionTunTransportOff
	case "l7sni_on":
		return ActionL7SNIOn
	case "l7sni_off":
		return ActionL7SNIOff
	case "l7q_off":
		return ActionL7SNIQUICOff
	case "l7q_obs":
		return ActionL7SNIQUICObserve
	case "l7q_act":
		return ActionL7SNIQUICAct
	case "l7sni_stats":
		return ActionL7SNIStats
	case "wd_show":
		return ActionWatchdogShow
	case "wd_enable":
		return ActionWatchdogEnable
	case "wd_disable":
		return ActionWatchdogDisable
	case "wd_log":
		return ActionWatchdogLog
	case "rci_show":
		return ActionRCIShow
	case "rci_on":
		return ActionRCIOn
	case "rci_off":
		return ActionRCIOff
	case "logs":
		return ActionDaemonLog
	}
	return ""
}

func (b *TelegramBot) sendMainMenu(ctx context.Context, chatID int64) {
	b.sendMessageKB(ctx, chatID, mainMenuText(), mainMenuKB())
}

func (b *TelegramBot) routerCardText(id string) string {
	for _, r := range b.Store.Routers() {
		if r.ID != id {
			continue
		}
		s := routerDot(r.LastPollAt) + " " + r.ID
		if r.Name != "" {
			s += " (" + r.Name + ")"
		}
		s += " — " + heardText(r)
		if r.LastStatus != "" {
			age := "только что"
			if d := time.Since(r.LastStatusAt); d > time.Minute {
				age = shortDur(d) + " назад"
			}
			s += "\n\n" + strings.TrimRight(r.LastStatus, "\n") + "\n\n(данные " + age + ")"
		} else {
			s += "\n\nснимок состояния ещё не пришёл"
		}
		return s
	}
	return "роутер " + id + " не найден"
}

// editCB replaces the callback's source message, falling back to a fresh
// message if the edit fails (e.g. the original is too old to edit).
func (b *TelegramBot) editCB(ctx context.Context, cb tgCallbackQuery, text string, kb inlineKeyboard) {
	if cb.Message == nil {
		return
	}
	if !b.editMessageText(ctx, cb.Message.Chat.ID, cb.Message.MessageID, text, kb) {
		b.sendMessageKB(ctx, cb.Message.Chat.ID, text, kb)
	}
}

func (b *TelegramBot) handleCallback(ctx context.Context, cb tgCallbackQuery) {
	if cb.Message == nil || !b.AllowedChats[cb.Message.Chat.ID] {
		b.answerCallback(ctx, cb.ID, "")
		return
	}
	chatID, msgID := cb.Message.Chat.ID, cb.Message.MessageID
	ctx = withOrigin(ctx, origin{chat: chatID, msg: msgID, tap: b.screens.touch(chatID, msgID)})
	b.inBackground(chatID, func() { b.answerCallback(ctx, cb.ID, "") })

	data := cb.Data
	switch {
	case strings.HasPrefix(data, "mcp:"):
		if !b.mcpOwner(cb.Message.Chat, cb.From) {
			b.editCB(ctx, cb, "MCP доступен только владельцу в личном чате. Проверьте mcp_owner_id на сервере.", backKB("menu"))
			return
		}
		op, id, ok := strings.Cut(strings.TrimPrefix(data, "mcp:"), ":")
		if ok {
			b.mcpCallback(ctx, cb, op, id)
		}
	case data == "menu":
		b.editCB(ctx, cb, mainMenuText(), mainMenuKB())
	case data == "help":
		b.editCB(ctx, cb, helpText, backKB("menu"))
	case data == "svup":
		b.editCB(ctx, cb, "Обновить серверную часть бота до последнего релиза?\nСервис перезапустится.", inlineKeyboard{InlineKeyboard: [][]inlineButton{
			{{Text: "⬆️ Да, обновить", CallbackData: "svupyes"}},
			{{Text: "↩️ Отмена", CallbackData: "menu"}},
		}})
	case data == "svupyes":
		b.editCB(ctx, cb, b.triggerServerUpdate(cb.Message.Chat.ID), backKB("menu"))
	case data == "updallyes":
		b.updateAllYes(ctx, cb)
	case data == "updallno":
		b.updateAllNo(ctx, cb)
	case strings.HasPrefix(data, "cpy") && b.handleCopyCallback(ctx, cb, data):
		// the copy of the server's settings: cpy, cpysend, cpyread, cpyyes/cpyno
	case data == "routers":
		b.editCB(ctx, cb, b.listRouters(), b.routersListKB())
	case data == "add":
		b.startAddRouterWizard(ctx, cb.Message.Chat.ID)
	case strings.HasPrefix(data, "srcm:"):
		id := strings.TrimPrefix(data, "srcm:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.editCB(ctx, cb, sourcesScreenText(id), sourcesScreenKB(id))
	case strings.HasPrefix(data, "wdm:"):
		id := strings.TrimPrefix(data, "wdm:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.editCB(ctx, cb, watchdogScreenText(id), watchdogScreenKB(id))
	case strings.HasPrefix(data, "rcim:"):
		id := strings.TrimPrefix(data, "rcim:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.editCB(ctx, cb, rciScreenText(id), rciScreenKB(id))
	case strings.HasPrefix(data, "rcitok:"):
		b.startRCITokenWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "rcitok:"))
	case strings.HasPrefix(data, "rcitokdel:"):
		b.enqueueCardArgs(ctx, cb, strings.TrimPrefix(data, "rcitokdel:"), ActionRCIToken, []string{""})
	case strings.HasPrefix(data, "ptm:"):
		id := strings.TrimPrefix(data, "ptm:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.editCB(ctx, cb, portsTransportScreenText(id), portsTransportScreenKB(id))
	case strings.HasPrefix(data, "wgt:"):
		id := strings.TrimPrefix(data, "wgt:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.editCB(ctx, cb, wgTransportScreenText(id), wgTransportScreenKB(id))
	case strings.HasPrefix(data, "tunt:"):
		id := strings.TrimPrefix(data, "tunt:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.editCB(ctx, cb, tunTransportScreenText(id), tunTransportScreenKB(id))
	case b.handleAdaptiveSwitch(ctx, cb, data):
		// the 🎯 Адаптивная маршрутизация screen: adrt, act:adrt_*, adttl/adblk/adwid/adchk/adnam
	case strings.HasPrefix(data, "adx") && b.handleAdaptiveCallback(ctx, cb, data):
		// its lists: что в туннеле / сайты в памяти / исключения (adxO/adxL/adxI/adxE/adxM/adxX/adxP/adxR),
		// ⚙️ Дополнительно (adxA) and the 🔍 L7 SNI и QUIC screen (adxQ/adxS)
	case strings.HasPrefix(data, "diagf:"):
		b.inBackground(cb.Message.Chat.ID, func() { b.sendDiagFile(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "diagf:")) })
	case strings.HasPrefix(data, "ptwiz:"):
		b.startPortsWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "ptwiz:"))
	case strings.HasPrefix(data, "ptif:"):
		b.startProxyIfaceWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "ptif:"))
	case strings.HasPrefix(data, "ptin:"):
		id, rest, ok := strings.Cut(strings.TrimPrefix(data, "ptin:"), ":")
		proto, state, _ := strings.Cut(rest, ":")
		if !ok || (proto != "socks5" && proto != "http") || (state != "on" && state != "off") {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCardArgs(ctx, cb, id, ActionSetInbound, []string{proto, state})
	case strings.HasPrefix(data, "ptpr:"):
		rest := strings.TrimPrefix(data, "ptpr:")
		id, proto, ok := strings.Cut(rest, ":")
		if !ok {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCardArgs(ctx, cb, id, ActionProxy0Config, []string{proto, ""})
	case strings.HasPrefix(data, "ptmss:"):
		rest := strings.TrimPrefix(data, "ptmss:")
		id, val, ok := strings.Cut(rest, ":")
		if !ok {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCardArgs(ctx, cb, id, ActionSetMSS, []string{val})
	case strings.HasPrefix(data, "corem:"):
		id := strings.TrimPrefix(data, "corem:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.inBackground(chatID, func() { // it asks GitHub
			pre, agent := b.livePrereleaseTag(ctx), b.agentVersion(id)
			b.editCB(ctx, cb, coreScreenText(id, pre, agent), coreScreenKB(id, pre, agent))
		})
	case strings.HasPrefix(data, "coreup:"):
		b.enqueueCardArgs(ctx, cb, strings.TrimPrefix(data, "coreup:"), ActionUpdateCore, nil)
	case strings.HasPrefix(data, "corepre:"):
		rest := strings.TrimPrefix(data, "corepre:")
		id, tag, ok := strings.Cut(rest, ":")
		if !ok || tag == "" {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCore(ctx, cb, id, tag)
	case strings.HasPrefix(data, "corestable:"):
		b.enqueueCore(ctx, cb, strings.TrimPrefix(data, "corestable:"), "stable")
	case strings.HasPrefix(data, "coreprev:"):
		b.enqueueCore(ctx, cb, strings.TrimPrefix(data, "coreprev:"), xraycore.PreviousTag)
	case strings.HasPrefix(data, "corefull:"):
		b.enqueueCore(ctx, cb, strings.TrimPrefix(data, "corefull:"), xraycore.FlavorFull)
	case strings.HasPrefix(data, "corelite:"):
		b.enqueueCore(ctx, cb, strings.TrimPrefix(data, "corelite:"), xraycore.FlavorLite)
	case strings.HasPrefix(data, "coresuper:"):
		b.enqueueCore(ctx, cb, strings.TrimPrefix(data, "coresuper:"), xraycore.FlavorSuperlite)
	case strings.HasPrefix(data, "dn") && b.handleDNSCallback(ctx, cb, data):
		// the 🧭 DNS flow (dnsm/dnp/dna/dntest/dnoff/dncust)
	case strings.HasPrefix(data, "adn") && b.handleAddonsCallback(ctx, cb, data):
		// the 🧩 Дополнения flow (adnm/adn/adni/adnr/adns/adnc)
	case strings.HasPrefix(data, "rs") && b.handleScanCallback(ctx, cb, data):
		// the 🔎 find-related-domains flow (rsq/rsx/rst/rsp/rsm/rsa)
	case strings.HasPrefix(data, "rtm:"):
		b.openRoutesScreen(ctx, cb, strings.TrimPrefix(data, "rtm:"))
	case strings.HasPrefix(data, "rtp") && b.handlePresetCallback(ctx, cb, data):
		// the 📦 Готовые списки flow (rtp/rtpc/rtps/rtpa/rtpy)
	case strings.HasPrefix(data, "rt") && b.handleRouteCallback(ctx, cb, data):
		// the 📍 Маршруты list-first flow (rtL/rtI/rtSi/rtT/rtEa/rtEd/rtDel/rtDy/rtNew/rtIm)
	case strings.HasPrefix(data, "srcp:"):
		b.startSlotSourceWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "srcp:"), true)
	case strings.HasPrefix(data, "srcb:"):
		b.startSlotSourceWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "srcb:"), false)
	case strings.HasPrefix(data, "rename:"):
		b.startRenameWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "rename:"))
	case strings.HasPrefix(data, "router:"):
		id := strings.TrimPrefix(data, "router:")
		b.editCB(ctx, cb, b.routerCardText(id), routerCardKB(id))
	case strings.HasPrefix(data, "install:"):
		id := strings.TrimPrefix(data, "install:")
		tok, ok := b.Store.TokenFor(id)
		if !ok {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		// Leave the card in place; send the commands as their own
		// message so the <pre> block is separately copyable.
		b.sendConfigureHint(ctx, cb.Message.Chat.ID, id, tok)
	case strings.HasPrefix(data, "del:"):
		id := strings.TrimPrefix(data, "del:")
		b.editCB(ctx, cb, "Удалить роутер "+id+" из реестра?\nАгент на самом роутере не трогается.", deleteConfirmKB(id))
	case strings.HasPrefix(data, "delyes:"):
		id := strings.TrimPrefix(data, "delyes:")
		if err := b.Store.RemoveRouter(id); err != nil {
			b.editCB(ctx, cb, "не удалено: "+err.Error(), routerCardKB(id))
			return
		}
		b.editCB(ctx, cb, "роутер "+id+" удалён.\n\n"+b.listRouters(), b.routersListKB())
	case strings.HasPrefix(data, "upd:"):
		id := strings.TrimPrefix(data, "upd:")
		b.editCB(ctx, cb, "Обновить агент на "+id+"?\nПереустановит .ipk и перезапустит демон.", updateConfirmKB(id))
	case strings.HasPrefix(data, "updyes:"):
		b.handleActionCallback(ctx, cb, "act:self_update:"+strings.TrimPrefix(data, "updyes:"))
	case strings.HasPrefix(data, "act:"):
		b.handleActionCallback(ctx, cb, data)
	default:
		b.editCB(ctx, cb, "неизвестная кнопка", mainMenuKB())
	}
}

// handleActionCallback enqueues a router-card command, shows "queued" in
// place, then edits the same message again with the result when it
// arrives (or a not-answered note on timeout).
func (b *TelegramBot) handleActionCallback(ctx context.Context, cb tgCallbackQuery, data string) {
	parts := strings.SplitN(data, ":", 3)
	if len(parts) != 3 {
		b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
		return
	}
	name, id := parts[1], parts[2]
	action := callbackAction(name)
	if action == "" {
		b.editCB(ctx, cb, "не поддерживается: "+name, routerCardKB(id))
		return
	}
	b.enqueueCardArgs(ctx, cb, id, action, nil)
}

// enqueueCardArgs queues one command for a router, shows "queued" on the
// card in place, then edits the same message with the result. Same flow
// as handleActionCallback, but for buttons that carry their own action
// and args rather than an "act:<name>:<id>" string.
func (b *TelegramBot) enqueueCardArgs(ctx context.Context, cb tgCallbackQuery, id, action string, args []string) {
	if !b.Store.HasRouter(id) {
		b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
		return
	}
	cmdID, err := b.enqueue(id, action, args)
	if err != nil {
		b.editCB(ctx, cb, notQueued(err), routerCardKB(id))
		return
	}
	chatID, msgID := cb.Message.Chat.ID, cb.Message.MessageID
	if action == ActionSelfUpdate {
		// The real outcome arrives later, from a separate request (see
		// notifySelfUpdate's own doc comment) -- remember where to put
		// it instead of leaving this message to sit unchanged forever.
		b.rememberSelfUpdateMsg(id, chatID, msgID)
	}
	b.editMessageText(ctx, chatID, msgID, b.routerCardText(id)+"\n\n⏳ команда в очереди…", routerCardKB(id))
	b.inBackground(chatID, func() { b.awaitActionResult(ctx, chatID, msgID, cmdID, b.waitFor(action)) })
}

// awaitActionResult waits up to wait for the router's answer and puts it on the
// card; wait is longer for an action that may have to install a package
// (TelegramBot.waitFor).
func (b *TelegramBot) awaitActionResult(ctx context.Context, chatID int64, msgID int, cmd sentCommand, wait time.Duration) {
	result, ok := b.await(ctx, cmd, wait)
	var extra string
	switch {
	case !ok:
		extra = cmd.unanswered()
	case result.Err != "":
		extra = "⚠️ ошибка:\n" + result.Err
	default:
		extra = result.Output
	}
	b.editMessageText(ctx, chatID, msgID, b.routerCardText(cmd.routerID)+"\n\n"+extra, routerCardKB(cmd.routerID))
}
