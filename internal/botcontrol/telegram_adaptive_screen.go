package botcontrol

import (
	"context"
	"fmt"
	"strings"
)

// The 🎯 Адаптивная маршрутизация screen: one switch, the two lists
// (telegram_adaptive.go) and nothing else. What the switch turns on is the
// router's business (RouterHandler.adaptiveRouteOn). Everything that rarely needs
// a hand -- how long an address is kept, how readily a whole network is taken,
// the site names, the SSH commands -- is one tap further, on ⚙️ Дополнительно.
//
// The screen offers only what fits the state of the switch, so it asks the router
// first. Not knowing is a state of its own, with both buttons: a router that is
// away runs a queued command when it is back.
//
// Callback data: "adrt:<router>" opens the screen, "act:adrt_on:<router>" and
// "act:adrt_off:<router>" are the switch. "adxA:<router>" opens ⚙️ Дополнительно,
// whose buttons are "adttl:", "adblk:", "adwid:", "adchk:", "adnam:" and
// "act:adrt_flush:<router>". All but adxA and adnam are older than this layout:
// buttons in messages from before it keep working.

// adaptiveState is where the switch stands, as far as the router said.
type adaptiveState struct {
	known  bool
	on     bool
	noRule bool   // on, but the redirect rule is not in the firewall right now
	names  bool   // L7 SNI is on
	count  int    // addresses going through the tunnel, -1: not said
	best   bool   // everything is set as recommended
	tuned  string // what is not, in the router's words
}

// parseAdaptiveShow reads the state out of the router's adrt_show answer. That is
// a text for people, and read here on purpose: every agent answers it, so the
// screen also works with one that is older than the control server.
func parseAdaptiveShow(out string) adaptiveState {
	st := adaptiveState{count: -1}
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, adaptiveShowOn):
			st.known, st.on = true, true
		case strings.HasPrefix(line, adaptiveShowOff):
			st.known = true
		case strings.HasPrefix(line, adaptiveShowNoRule):
			st.noRule = true
		case strings.HasPrefix(line, adaptiveShowNames):
			st.names = true
		case strings.HasPrefix(line, adaptiveShowBest):
			st.best = true
		case strings.HasPrefix(line, adaptiveShowTuned):
			st.tuned = strings.TrimPrefix(line, adaptiveShowTuned)
		case strings.HasPrefix(line, adaptiveShowCount):
			n, _, _ := strings.Cut(strings.TrimPrefix(line, adaptiveShowCount), " ")
			st.count = atoiOr(n, -1)
		}
	}
	return st
}

func adaptiveScreenTitle(id string) string {
	return "🎯 Адаптивная маршрутизация — " + id
}

func adaptiveScreenText(id string, st adaptiveState, head string) string {
	var b strings.Builder
	b.WriteString(adaptiveScreenTitle(id) + "\n\n")
	switch {
	case !st.known:
		b.WriteString("❔ Не удалось узнать, включена ли она. Кнопки сработают, как только роутер выйдет на связь.")
	case !st.on:
		b.WriteString("⛔ Выключена.")
		if st.names {
			b.WriteString(" L7 SNI (узнавание сайтов по имени) при этом включён: без неё он только считает.")
		}
	case st.noRule:
		b.WriteString("⚠️ Включена, но пока не действует: правило перенаправления на роутере не стоит. " +
			"Раз в пару минут он проверяет его и ставит сам; если не помогает — 🩺 Doctor на карточке роутера.")
	case st.count > 0:
		fmt.Fprintf(&b, "✅ Работает. Адресов в туннеле сейчас: %d.", st.count)
	case st.count == 0:
		b.WriteString("✅ Работает. Пока в туннеле пусто: адреса появятся, когда роутер заметит заблокированный сайт.")
	default:
		b.WriteString("✅ Включена.")
	}
	b.WriteString("\n\nРоутер сам замечает сайты, которые не открываются напрямую, и пускает их через туннель. " +
		"Списки для этого не нужны, всё остальное идёт как раньше.")
	switch {
	case !st.known:
	case st.on:
		switch {
		case st.tuned != "":
			b.WriteString("\n\n⚙️ Настройки отличаются от рекомендуемых: " + st.tuned + ".")
		case st.best:
			b.WriteString("\n\nНастройки рекомендуемые, менять ничего не нужно.")
		}
		b.WriteString("\n\nЕсли в туннель попало лишнее, откройте «📋 Что в туннеле» и исключите этот адрес.")
	default:
		b.WriteString("\n\nВключается одной кнопкой: роутер сам поставит рекомендуемые настройки и скачает, чего не хватает. " +
			"Туннель при этом ненадолго прервётся.")
	}
	return withHead(head, b.String())
}

func adaptiveScreenKB(id string, st adaptiveState) inlineKeyboard {
	on := inlineButton{Text: "✅ Включить", CallbackData: "act:adrt_on:" + id}
	off := inlineButton{Text: "⛔ Выключить", CallbackData: "act:adrt_off:" + id}
	var rows [][]inlineButton
	switch {
	case !st.known:
		rows = [][]inlineButton{{on, off}, {{Text: "🔄 Спросить ещё раз", CallbackData: "adrt:" + id}}}
	case st.on:
		rows = [][]inlineButton{
			{{Text: "📋 Что в туннеле", CallbackData: "adxO:" + id}, {Text: "🚫 Исключения", CallbackData: "adxX:" + id}},
			{{Text: "⚙️ Дополнительно", CallbackData: "adxA:" + id}},
			{off},
		}
		if st.tuned != "" { // switching on once more is what puts them back
			back := inlineButton{Text: "↩️ Вернуть рекомендуемые", CallbackData: on.CallbackData}
			rows = append([][]inlineButton{{back}}, rows...)
		}
	default:
		rows = [][]inlineButton{{on}}
		if st.names { // switched on by itself, or left on by an agent before v0.32.136
			rows = append(rows, []inlineButton{{Text: "🔍 L7 SNI и QUIC", CallbackData: "adxQ:" + id}})
		}
	}
	return inlineKeyboard{InlineKeyboard: append(rows, []inlineButton{{Text: "⬅️ Назад", CallbackData: "router:" + id}})}
}

// adaptiveMoreText is ⚙️ Дополнительно. head is the router's answer: how
// everything is set (adrt_show) when the screen opens, what a button did after
// that.
func adaptiveMoreText(id, head string) string {
	return withHead(head, "⚙️ Дополнительно — "+id+"\n\n"+
		"Менять здесь обычно ничего не нужно.\n\n"+
		"• TTL — на сколько часов найденный адрес остаётся в туннеле.\n"+
		"• Блок — сколько заблокированных адресов должно найтись в одной сети /24, чтобы в туннель ушла "+
		"вся сеть. Нужно для сервисов, которые часто меняют адреса (Instagram), но у больших компаний "+
		"вместе с нужным уходит и соседнее. «Откл» — только сами адреса.\n"+
		"• Потолок — самая большая сеть, которую можно забрать целиком: /24 — маленькая, /16 — огромная.\n"+
		"• Проверка напрямую — роутер сам пробует открыть адрес мимо туннеля: открылся — туннель не нужен.\n"+
		"• Помнить сайты — сайт, который оказался заблокирован, роутер запоминает по имени: сменит адрес, а "+
		"в туннель всё равно пойдёт сразу. Имена он узнаёт из DNS-ответов домашним устройствам и никуда не отправляет.\n"+
		"• L7 SNI и QUIC — узнавать сайты из ваших списков по имени, даже если устройство спрашивает "+
		"не тот DNS, что стоит на роутере. L7 SNI включается вместе с адаптивной маршрутизацией, QUIC — отдельно.\n"+
		"• Очистить список — забыть всё найденное и начать заново; программа на роутере перезапустится.\n\n"+
		"Нельзя держать вместе с аддоном susanin (🧩 Дополнения): они мешают друг другу.\n\n"+
		"По SSH:\n"+
		"keenetic-xray transport adaptive show — как всё стоит\n"+
		"keenetic-xray transport adaptive list — что в туннеле и почему\n"+
		"keenetic-xray explain <сайт> — идёт ли сайт в туннель (в боте: /why "+id+" <сайт>)\n"+
		"keenetic-xray logs 200 | grep adaptive-route — что роутер решал")
}

func adaptiveMoreKB(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "TTL: 6ч", CallbackData: "adttl:" + id + ":6"}, {Text: "12ч", CallbackData: "adttl:" + id + ":12"},
			{Text: "18ч", CallbackData: "adttl:" + id + ":18"}, {Text: "24ч", CallbackData: "adttl:" + id + ":24"}},
		{{Text: "Блок: Откл", CallbackData: "adblk:" + id + ":-1"}, {Text: "4", CallbackData: "adblk:" + id + ":4"},
			{Text: "8", CallbackData: "adblk:" + id + ":8"}, {Text: "16", CallbackData: "adblk:" + id + ":16"}},
		{{Text: "Потолок: /24", CallbackData: "adwid:" + id + ":24"}, {Text: "/20", CallbackData: "adwid:" + id + ":20"},
			{Text: "/18 (по умолч.)", CallbackData: "adwid:" + id + ":18"}, {Text: "/16", CallbackData: "adwid:" + id + ":16"}},
		{{Text: "Проверка напрямую: вкл", CallbackData: "adchk:" + id + ":on"}, {Text: "Откл", CallbackData: "adchk:" + id + ":off"}},
		{{Text: "Помнить сайты: вкл", CallbackData: "adnam:" + id + ":on"}, {Text: "Откл", CallbackData: "adnam:" + id + ":off"}},
		{{Text: "🔍 L7 SNI и QUIC", CallbackData: "adxQ:" + id}},
		{{Text: "🧹 Очистить список", CallbackData: "act:adrt_flush:" + id}},
		{{Text: "🔄 Обновить", CallbackData: "adxA:" + id}, {Text: "⬅️ Назад", CallbackData: "adrt:" + id}},
	}}
}

// --- flows ---

// showAdaptiveScreen asks the router where the switch stands and draws the
// screen. head, when set, goes on top: what became of the button that led here.
//
// Nobody pressed a button for the state itself, so it is drawn only while the
// message is still on the tap that asked for it (as on the L7 screen).
func (b *TelegramBot) showAdaptiveScreen(ctx context.Context, chatID int64, msgID int, id, head string) {
	tap := b.screens.current(chatID, msgID)
	draw := func(st adaptiveState, head string) {
		b.editMessageText(ctx, chatID, msgID, adaptiveScreenText(id, st, head), adaptiveScreenKB(id, st))
	}
	cmdID, err := b.Store.Enqueue(id, ActionAdaptiveRouteShow, nil)
	if err != nil {
		draw(adaptiveState{}, withHead(head, "⚠️ не поставлено в очередь: "+err.Error()))
		return
	}
	b.editMessageText(ctx, chatID, msgID, withHead(head, adaptiveScreenTitle(id)+"\n\n⏳ спрашиваю роутер…"), backKB("router:"+id))
	b.inBackground(chatID, func() {
		res, ok := b.Store.AwaitResult(ctx, id, cmdID, b.resultTimeout())
		if b.screens.current(chatID, msgID) != tap {
			return
		}
		switch {
		case !ok:
			draw(adaptiveState{}, head)
		case res.Err != "":
			draw(adaptiveState{}, withHead(head, "⚠️ "+res.Err))
		default:
			draw(parseAdaptiveShow(res.Output), head)
		}
	})
}

// switchAdaptive presses the switch and draws the screen as it is afterwards.
func (b *TelegramBot) switchAdaptive(ctx context.Context, chatID int64, msgID int, id string, on bool) {
	action, wait := ActionAdaptiveRouteOff, "⏳ выключаю…"
	if on {
		action, wait = ActionAdaptiveRouteOn, "⏳ включаю… Если на роутере чего-то не хватает, он сначала это скачает, тогда ждать дольше."
	}
	b.runAndRedraw(ctx, chatID, msgID, id, action, nil,
		adaptiveScreenTitle(id)+"\n\n"+wait, backKB("router:"+id),
		func(res *Result) {
			if res != nil && res.Err != "" {
				// Refused, or broken off halfway: ask how it stands now.
				b.showAdaptiveScreen(ctx, chatID, msgID, id, answerHead(res))
				return
			}
			// The state is not asked for after a success: the router may be
			// restarting its daemon, and it has just said what it is.
			st := adaptiveState{known: res != nil, on: on, count: -1}
			b.editMessageText(ctx, chatID, msgID, adaptiveScreenText(id, st, answerHead(res)), adaptiveScreenKB(id, st))
		})
}

// showAdaptiveMore opens ⚙️ Дополнительно: the menu at once, how everything is
// set on top of it when the router has answered.
func (b *TelegramBot) showAdaptiveMore(ctx context.Context, cb tgCallbackQuery, id string) {
	b.editCB(ctx, cb, adaptiveMoreText(id, ""), adaptiveMoreKB(id))
	b.headFromRouter(ctx, cb, id, ActionAdaptiveRouteShow, func(head string) {
		b.editMessageText(ctx, cb.Message.Chat.ID, cb.Message.MessageID, adaptiveMoreText(id, head), adaptiveMoreKB(id))
	})
}

// setAdaptive runs a button of ⚙️ Дополнительно and stays on that screen.
func (b *TelegramBot) setAdaptive(ctx context.Context, chatID int64, msgID int, id, action string, args []string) {
	b.runAndRedraw(ctx, chatID, msgID, id, action, args,
		adaptiveMoreText(id, "⏳ …"), adaptiveMoreKB(id),
		func(res *Result) {
			b.editMessageText(ctx, chatID, msgID, adaptiveMoreText(id, answerHead(res)), adaptiveMoreKB(id))
		})
}

// adaptiveSettings are the buttons of ⚙️ Дополнительно that carry a value:
// "<name>:<router>:<value>".
var adaptiveSettings = map[string]string{
	"adttl": ActionAdaptiveRouteSetTTL,
	"adblk": ActionAdaptiveRouteSetBlockThreshold,
	"adwid": ActionAdaptiveRouteSetKnownRangeWidth,
	"adchk": ActionAdaptiveRouteSetCheck,
	"adnam": ActionAdaptiveRouteNames,
}

// handleAdaptiveSwitch routes the buttons of the screen and of ⚙️ Дополнительно
// that are not "adx" ones. Returns false if data is not one of them.
func (b *TelegramBot) handleAdaptiveSwitch(ctx context.Context, cb tgCallbackQuery, data string) bool {
	name, rest, _ := strings.Cut(strings.TrimPrefix(data, "act:"), ":")
	id, value, _ := strings.Cut(rest, ":")
	setting := adaptiveSettings[name]
	switch name {
	case "adrt", "adrt_on", "adrt_off", "adrt_flush", "adrt_show":
	default:
		if setting == "" {
			return false
		}
	}
	if !b.Store.HasRouter(id) {
		b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
		return true
	}
	chatID, msgID := cb.Message.Chat.ID, cb.Message.MessageID
	switch name {
	case "adrt":
		b.showAdaptiveScreen(ctx, chatID, msgID, id, "")
	case "adrt_on", "adrt_off":
		b.switchAdaptive(ctx, chatID, msgID, id, name == "adrt_on")
	case "adrt_flush":
		b.setAdaptive(ctx, chatID, msgID, id, ActionAdaptiveRouteFlush, nil)
	case "adrt_show": // a button of the screen up to v0.32.135
		b.showAdaptiveMore(ctx, cb, id)
	default:
		b.setAdaptive(ctx, chatID, msgID, id, setting, []string{value})
	}
	return true
}

// --- shared with the L7 screen ---

// answerHead is the router's answer to a button as the top of a screen; nil is
// no answer in time.
func answerHead(res *Result) string {
	switch {
	case res == nil:
		return "⌛ роутер не ответил — изменение выполнится, когда он выйдет на связь"
	case res.Err != "":
		return "⚠️ " + res.Err
	}
	if head := strings.TrimSpace(res.Output); head != "" {
		return head
	}
	return "✅ готово"
}

// runAndRedraw queues one command from a button, shows wait and kb meanwhile, and
// gives the router's answer to done, nil if there was none in time. A command that
// may install packages first gets as long as that can take (waitFor), not the 20 s
// of an ordinary button.
func (b *TelegramBot) runAndRedraw(ctx context.Context, chatID int64, msgID int, id, action string, args []string,
	wait string, kb inlineKeyboard, done func(res *Result)) {
	cmdID, err := b.Store.Enqueue(id, action, args)
	if err != nil {
		done(&Result{Err: "не поставлено в очередь: " + err.Error()})
		return
	}
	b.editMessageText(ctx, chatID, msgID, wait, kb)
	b.inBackground(chatID, func() {
		res, ok := b.Store.AwaitResult(ctx, id, cmdID, b.waitFor(action))
		if !ok {
			res = nil
		}
		done(res)
	})
}

// headFromRouter asks the router for the text that belongs on top of a screen
// already on display, and gives it to draw. The screen must not wait for the
// router -- it is a menu -- and must not fail without one: no answer, or an error
// (an agent older than the control server does not know the action), leaves the
// screen as it was.
//
// Nothing the operator pressed asks for this to be drawn, so it is drawn only
// while the message is still on the tap that opened the screen: an operator who
// has already gone Back must not have that screen replaced by this one when the
// router finally answers.
func (b *TelegramBot) headFromRouter(ctx context.Context, cb tgCallbackQuery, id, action string, draw func(head string)) {
	chatID, msgID := cb.Message.Chat.ID, cb.Message.MessageID
	tap := b.screens.current(chatID, msgID)
	cmdID, err := b.Store.Enqueue(id, action, nil)
	if err != nil {
		return
	}
	b.inBackground(chatID, func() {
		res, ok := b.Store.AwaitResult(ctx, id, cmdID, b.resultTimeout())
		if !ok || res.Err != "" || b.screens.current(chatID, msgID) != tap {
			return
		}
		if head := strings.TrimSpace(res.Output); head != "" {
			draw(head)
		}
	})
}
