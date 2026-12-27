package botcontrol

import (
	"context"
	"fmt"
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
		{{Text: "⬆️ Обновить сервер", CallbackData: "svup"}, {Text: "❔ Справка", CallbackData: "help"}},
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

// triggerServerUpdate touches the file the systemd .path unit watches.
// The root oneshot it fires re-runs server-install.sh; the control-server
// process is restarted out from under this one, so there's no result to
// report back beyond "queued". The rest is up to the next process
// (ServerStarted), which is told what chat to answer.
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
		"xray всегда слушает оба локальных входа сразу — SOCKS5 и HTTP. " +
		"Здесь настраивается, на какой из них и через какой Proxy-интерфейс Keenetic заворачивать LAN-трафик.\n\n" +
		"• Порты — сменить номера локальных входов SOCKS/HTTP.\n" +
		"• SOCKS5 / HTTP — какой протокол отдаёт Proxy-интерфейс.\n" +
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
		{{Text: "SOCKS5", CallbackData: "ptpr:" + id + ":socks5"}, {Text: "HTTP", CallbackData: "ptpr:" + id + ":http"}},
		{{Text: "✏️ Интерфейс Keenetic", CallbackData: "ptif:" + id}},
		{{Text: "📶 MSS: Авто", CallbackData: "ptmss:" + id + ":auto"}, {Text: "1400", CallbackData: "ptmss:" + id + ":1400"}},
		{{Text: "1280", CallbackData: "ptmss:" + id + ":1280"}, {Text: "MSS: Выкл", CallbackData: "ptmss:" + id + ":off"}},
		{{Text: "🔌 WG-транспорт", CallbackData: "wgt:" + id}, {Text: "🧭 DNS", CallbackData: "dnsm:" + id}},
		{{Text: "🕳 TUN-транспорт (эксперим.)", CallbackData: "tunt:" + id}},
		{{Text: "🎯 Адаптивная маршрутизация", CallbackData: "adrt:" + id}},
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
		"Состояние — 📊 Показать."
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
		"Состояние, счётчики пакетов и несущая — 📊 Показать."
}

func tunTransportScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "✅ Включить", CallbackData: "act:tun_on:" + id}, {Text: "⛔ Выключить", CallbackData: "act:tun_off:" + id}},
		{{Text: "📊 Показать", CallbackData: "act:tun_show:" + id}, {Text: "⬅️ Назад", CallbackData: "ptm:" + id}},
	}}
}

func adaptiveRouteScreenText(id string) string {
	return "🎯 Адаптивная маршрутизация " + id + "\n\n" +
		"Свой классификатор следит за conntrack и сам ловит адреса, которые выглядят " +
		"заблокированными (соединение не открывается, сброшено в ответ на запрос или замерло) — " +
		"без списка доменов. Такой адрес сначала пускается в туннель на пробу: пришли через него " +
		"данные — остаётся там на часы, не пришли — возвращается на прямой путь. " +
		"Заодно роутер сам пробует открыть его напрямую (и адреса соединений, замерших в самом " +
		"начале): открылся — туннель не нужен. " +
		"Пойманный адрес идёт через REDIRECT в локальный xray и едет тем же каналом " +
		"(vless/naive), что уже активен по failover. QUIC (UDP/443) к такому адресу не " +
		"пересылается: роутер сразу отвечает отказом (ICMP), и браузер или приложение " +
		"уходит на TCP — тот самый, что заворачивается.\n\n" +
		"⚠️ Тестовая фича, не до конца обкатана на разных сценариях — возможны шероховатости. " +
		"Нельзя включать одновременно с аддоном susanin (🧩 Дополнения) — та же идея, " +
		"конфликтующий дата-плейн; включение это теперь проверяет само.\n\n" +
		"Памятка для SSH:\n" +
		"`transport adaptive show|on|off|flush` — статус/вкл/выкл/очистить список адресов\n" +
		"`transport adaptive list` — что сейчас перенаправлено и почему (то же, что 📋 ниже)\n" +
		"`explain <имя|ip>` — идёт ли сайт в туннель и почему (в боте: /why " + id + " <имя|ip>)\n" +
		"`transport adaptive excluded|exclude <ip|сеть>|include <ip|сеть>` — список исключений\n" +
		"`transport adaptive check on|off` — проверка напрямую: вкл/выкл\n" +
		"`keenetic-xray logs 200 | grep adaptive-route` — лог классификатора\n" +
		"`tail -f /opt/var/log/keenetic-xray/daemon.log` — живой лог на лету, что куда редиректится прямо сейчас\n" +
		"`/opt/etc/init.d/S99keenetic-xray restart` — полный рестарт демона\n\n" +
		"⚠️ Если в туннель уходит то, что и так работает напрямую — это ложный улов классификатора: " +
		"подтверждённый адрес держится до своего TTL, рестарт демона и выкл/вкл его не отпускают. " +
		"Кнопка 🧹 Очистить список чистит и адреса, и память классификатора, и сама перезапускает " +
		"демон — соединение коротко мигнёт, это ожидаемо.\n\n" +
		"📋 Что перенаправлено — что в туннеле сейчас и почему: пробы (адрес на минуту пущен в туннель, смотрим, " +
		"поможет ли), подтверждённые и забранные подсети, с устройством из LAN, которое их вызвало. Сверху счётчики " +
		"за час и сутки: сколько проб подтвердилось, сколько истекло без вердикта, сколько не помогло.\n" +
		"🚫 Исключения — адреса и сети, которые не должны уходить в туннель никогда. Исключить можно из карточки " +
		"адреса: он сразу пропадёт из перенаправления, а классификатор и l7sni его больше не вернут. " +
		"↩️ возвращает запись.\n\n" +
		"TTL подтверждённых адресов (сколько держать адрес перенаправленным без переповторной проверки) — кнопки ниже.\n\n" +
		"Порог укрупнения блока — если несколько подтверждённых адресов оказались в одной /24, " +
		"классификатор забирает в туннель всю сеть целиком, а не только их (нужно для CDN с " +
		"быстрой ротацией адресов вроде Instagram). Обратная сторона: у крупного " +
		"мультисервисного провайдера (Яндекс, Ozon, ...) так может задеть и никогда не " +
		"блокировавшиеся соседние сервисы. Откл — только точные адреса, без укрупнения вообще; " +
		"чем выше порог, тем менее охотно срабатывает укрупнение — кнопки ниже.\n\n" +
		"Потолок расширения блока — отдельная ручка: если классификатор узнал реальный диапазон " +
		"провайдера (не просто /24-догадку) и укрупнение выше сработало, он может забрать в " +
		"туннель диапазон целиком, вплоть до этого потолка. /24 — практически не расширяет за " +
		"пределы обычной /24-догадки; /16 — разрешает забрать весь крупный провайдерский блок. " +
		"Не отключает укрупнение (для этого — порог выше), только ограничивает, насколько широко " +
		"оно может зайти — кнопки ниже.\n\n" +
		"🔍 L7 SNI и QUIC — отдельная надстройка: читает имена TLS/HTTP (и QUIC) прямо с провода " +
		"и досылает в тот же список адресов совпадения с твоими routes, даже если DNS-запрос сам " +
		"роутер не видел. Включение, режимы QUIC и счётчики — на своём экране, кнопка ниже.\n\n" +
		"Состояние — 📊 Показать."
}

func adaptiveRouteScreenKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "✅ Включить", CallbackData: "act:adrt_on:" + id}, {Text: "⛔ Выключить", CallbackData: "act:adrt_off:" + id}},
		{{Text: "TTL: 6ч", CallbackData: "adttl:" + id + ":6"}, {Text: "12ч", CallbackData: "adttl:" + id + ":12"},
			{Text: "18ч", CallbackData: "adttl:" + id + ":18"}, {Text: "24ч", CallbackData: "adttl:" + id + ":24"}},
		{{Text: "Блок: Откл", CallbackData: "adblk:" + id + ":-1"}, {Text: "4", CallbackData: "adblk:" + id + ":4"},
			{Text: "8", CallbackData: "adblk:" + id + ":8"}, {Text: "16", CallbackData: "adblk:" + id + ":16"}},
		{{Text: "Потолок: /24", CallbackData: "adwid:" + id + ":24"}, {Text: "/20", CallbackData: "adwid:" + id + ":20"},
			{Text: "/18 (по умолч.)", CallbackData: "adwid:" + id + ":18"}, {Text: "/16", CallbackData: "adwid:" + id + ":16"}},
		{{Text: "Проверка напрямую: вкл", CallbackData: "adchk:" + id + ":on"}, {Text: "Откл", CallbackData: "adchk:" + id + ":off"}},
		{{Text: "🔍 L7 SNI и QUIC", CallbackData: "adxQ:" + id}},
		{{Text: "📋 Что перенаправлено", CallbackData: "adxO:" + id}, {Text: "🚫 Исключения", CallbackData: "adxX:" + id}},
		{{Text: "🧹 Очистить список", CallbackData: "act:adrt_flush:" + id}},
		{{Text: "📊 Показать", CallbackData: "act:adrt_show:" + id}, {Text: "⬅️ Назад", CallbackData: "ptm:" + id}},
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
	case "adrt_show":
		return ActionAdaptiveRouteShow
	case "adrt_on":
		return ActionAdaptiveRouteOn
	case "adrt_off":
		return ActionAdaptiveRouteOff
	case "adrt_flush":
		return ActionAdaptiveRouteFlush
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
		switch {
		case r.LastPollAt.IsZero():
			s += " — ещё не подключался"
		case routerOnline(r.LastPollAt):
			s += " — на связи, poll " + shortDur(time.Since(r.LastPollAt)) + " назад"
		default:
			s += " — молчит с " + r.LastPollAt.Format("2006-01-02 15:04")
		}
		if r.Pending > 0 {
			s += fmt.Sprintf(", в очереди: %d", r.Pending)
		}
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
	b.answerCallback(ctx, cb.ID, "")
	b.screens.touch(cb.Message.Chat.ID, cb.Message.MessageID)

	data := cb.Data
	switch {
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
	case strings.HasPrefix(data, "adrt:"):
		id := strings.TrimPrefix(data, "adrt:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		b.editCB(ctx, cb, adaptiveRouteScreenText(id), adaptiveRouteScreenKB(id))
	case strings.HasPrefix(data, "adx") && b.handleAdaptiveCallback(ctx, cb, data):
		// the 🎯 lists: что перенаправлено / исключения (adxO/adxL/adxI/adxE/adxX/adxP/adxR)
		// and the 🔍 L7 SNI и QUIC screen (adxQ/adxS)
	case strings.HasPrefix(data, "diagf:"):
		go b.sendDiagFile(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "diagf:"))
	case strings.HasPrefix(data, "ptwiz:"):
		b.startPortsWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "ptwiz:"))
	case strings.HasPrefix(data, "ptif:"):
		b.startProxyIfaceWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "ptif:"))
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
	case strings.HasPrefix(data, "adttl:"):
		rest := strings.TrimPrefix(data, "adttl:")
		id, hours, ok := strings.Cut(rest, ":")
		if !ok {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCardArgs(ctx, cb, id, ActionAdaptiveRouteSetTTL, []string{hours})
	case strings.HasPrefix(data, "adblk:"):
		rest := strings.TrimPrefix(data, "adblk:")
		id, n, ok := strings.Cut(rest, ":")
		if !ok {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCardArgs(ctx, cb, id, ActionAdaptiveRouteSetBlockThreshold, []string{n})
	case strings.HasPrefix(data, "adwid:"):
		rest := strings.TrimPrefix(data, "adwid:")
		id, n, ok := strings.Cut(rest, ":")
		if !ok {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCardArgs(ctx, cb, id, ActionAdaptiveRouteSetKnownRangeWidth, []string{n})
	case strings.HasPrefix(data, "adchk:"):
		id, on, ok := strings.Cut(strings.TrimPrefix(data, "adchk:"), ":")
		if !ok {
			b.editCB(ctx, cb, "плохая кнопка", mainMenuKB())
			return
		}
		b.enqueueCardArgs(ctx, cb, id, ActionAdaptiveRouteSetCheck, []string{on})
	case strings.HasPrefix(data, "corem:"):
		id := strings.TrimPrefix(data, "corem:")
		if !b.Store.HasRouter(id) {
			b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
			return
		}
		pre, agent := b.livePrereleaseTag(ctx), b.agentVersion(id)
		b.editCB(ctx, cb, coreScreenText(id, pre, agent), coreScreenKB(id, pre, agent))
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
	cmdID, err := b.Store.Enqueue(id, action, args)
	if err != nil {
		b.editCB(ctx, cb, "не поставлено в очередь: "+err.Error(), routerCardKB(id))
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
	go b.awaitActionResult(ctx, chatID, msgID, id, cmdID, b.waitFor(action))
}

// awaitActionResult waits up to wait for the router's answer and puts it on the
// card; wait is longer for an action that may have to install a package
// (TelegramBot.waitFor).
func (b *TelegramBot) awaitActionResult(ctx context.Context, chatID int64, msgID int, routerID, cmdID string, wait time.Duration) {
	result, ok := b.Store.AwaitResult(ctx, routerID, cmdID, wait)
	var extra string
	switch {
	case !ok:
		extra = "⌛ роутер не ответил — выполнится при следующем poll"
	case result.Err != "":
		extra = "⚠️ ошибка:\n" + result.Err
	default:
		extra = result.Output
	}
	b.editMessageText(ctx, chatID, msgID, b.routerCardText(routerID)+"\n\n"+extra, routerCardKB(routerID))
}
