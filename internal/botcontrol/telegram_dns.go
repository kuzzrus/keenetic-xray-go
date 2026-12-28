package botcontrol

import (
	"context"
	"fmt"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/dnsupstream"
)

// The 🧭 DNS screen (under ⚙️ Порты и транспорт) points Keenetic's
// built-in dns-proxy at a chosen DoT/DoH provider or custom upstreams.
// Provider buttons come straight from the compiled-in dnsupstream
// catalogue; "📊 Проверить" asks the router to benchmark them.

func dnsScreenKB(id string) inlineKeyboard {
	var rows [][]inlineButton
	ps := dnsupstream.Providers()
	for i := 0; i < len(ps); i += 2 {
		row := []inlineButton{{Text: ps[i].Name, CallbackData: "dnp:" + id + ":" + ps[i].ID}}
		if i+1 < len(ps) {
			row = append(row, inlineButton{Text: ps[i+1].Name, CallbackData: "dnp:" + id + ":" + ps[i+1].ID})
		}
		rows = append(rows, row)
	}
	rows = append(rows,
		[]inlineButton{{Text: "📊 Проверить", CallbackData: "dntest:" + id}, {Text: "✏️ Свои", CallbackData: "dncust:" + id}},
		[]inlineButton{{Text: "⛔ Убрать наши", CallbackData: "dnoff:" + id}, {Text: "⬅️ Назад", CallbackData: "ptm:" + id}},
	)
	return inlineKeyboard{InlineKeyboard: rows}
}

const dnsScreenBlurb = "🧭 DNS %s\n\n" +
	"Прописывает роутерному dns-proxy защищённый резолвер (DoT :853 / DoH :443). " +
	"Помогает, когда провайдерский DNS отдаёт подделки на заблокированные домены — " +
	"в том числе для маршрутизации по спискам (роутер снупит ответы).\n\n" +
	"Трогаем только апстримы из этого списка — твои свои (веб-интерфейс/CLI) не задеваются. " +
	"DoH обычно живучее к DPI, чем DoT.\n\n" +
	"«📊 Проверить» — замер задержки всех провайдеров прямо с роутера: топ-4, применить весь топ сразу или любой один.\n\n%s"

func (b *TelegramBot) openDNSScreen(ctx context.Context, cb tgCallbackQuery, id string) {
	if !b.Store.HasRouter(id) {
		b.editCB(ctx, cb, "нет такого роутера: "+id, b.routersListKB())
		return
	}
	chatID, msgID := cb.Message.Chat.ID, cb.Message.MessageID
	cmdID, err := b.Store.Enqueue(id, ActionDNSShow, nil)
	if err != nil {
		b.editCB(ctx, cb, "не поставлено в очередь: "+err.Error(), dnsScreenKB(id))
		return
	}
	b.editMessageText(ctx, chatID, msgID, fmt.Sprintf(dnsScreenBlurb, id, "⏳ читаю состояние…"), dnsScreenKB(id))
	b.inBackground(chatID, func() {
		state := "—"
		if res, ok := b.Store.AwaitResult(ctx, id, cmdID, b.resultTimeout()); ok {
			if res.Err != "" {
				state = "⚠️ " + res.Err
			} else if s := strings.TrimSpace(res.Output); s != "" {
				state = s
			}
		} else {
			state = "⌛ роутер не ответил"
		}
		b.editMessageText(ctx, chatID, msgID, fmt.Sprintf(dnsScreenBlurb, id, state), dnsScreenKB(id))
	})
}

// openDNSTestTopScreen runs dnsTestTop (the fastest few, by latency) and
// puts an apply button directly under each result -- replaces the old
// "📊 Проверить" flow, which printed a ~20-row table and left applying
// the winner to a separate trip through the full provider grid, matching
// its name back to a button by hand.
func (b *TelegramBot) openDNSTestTopScreen(ctx context.Context, cb tgCallbackQuery, id string) {
	chatID, msgID := cb.Message.Chat.ID, cb.Message.MessageID
	cmdID, err := b.Store.Enqueue(id, ActionDNSTestTop, nil)
	if err != nil {
		b.editCB(ctx, cb, "не поставлено в очередь: "+err.Error(), dnsScreenKB(id))
		return
	}
	b.editMessageText(ctx, chatID, msgID, "🧭 DNS "+id+"\n\n⏳ замеряю задержку…", dnsScreenKB(id))
	b.inBackground(chatID, func() {
		res, ok := b.Store.AwaitResult(ctx, id, cmdID, b.resultTimeout())
		if !ok {
			b.editMessageText(ctx, chatID, msgID, "🧭 DNS "+id+"\n\n⌛ роутер не ответил", dnsScreenKB(id))
			return
		}
		if res.Err != "" {
			b.editMessageText(ctx, chatID, msgID, "🧭 DNS "+id+"\n\n⚠️ "+res.Err, dnsScreenKB(id))
			return
		}
		rows := parseDNSTestTop(res.Output)
		if len(rows) == 0 {
			b.editMessageText(ctx, chatID, msgID, "🧭 DNS "+id+"\n\nничего не измерено", dnsScreenKB(id))
			return
		}
		b.rememberDNSTop(id, rows)
		b.editMessageText(ctx, chatID, msgID, dnsTestTopText(id, rows), dnsTestTopKB(id, rows))
	})
}

type dnsTestTopRow struct {
	ID, Name, DoTMs, DoHMs string // Ms fields are "" when that protocol didn't answer
}

// answeredMode is which of a tested provider's protocols to apply: the
// ones that answered -- a DoT port the network blocks must not end up
// among the router's upstreams. "" when neither did.
func (r dnsTestTopRow) answeredMode() string {
	switch {
	case r.DoTMs != "" && r.DoHMs != "":
		return "both"
	case r.DoTMs != "":
		return "dot"
	case r.DoHMs != "":
		return "doh"
	}
	return ""
}

// rememberDNSTop keeps a router's last test ranking for "✅ Применить
// весь топ": the whole list doesn't fit in callback_data's 64 bytes.
func (b *TelegramBot) rememberDNSTop(id string, rows []dnsTestTopRow) {
	b.dnsTopMu.Lock()
	defer b.dnsTopMu.Unlock()
	if b.dnsTop == nil {
		b.dnsTop = map[string][]dnsTestTopRow{}
	}
	b.dnsTop[id] = rows
}

// dnsTopPicks is the last ranking as dns_preset_multi arguments, each
// provider with only the protocols that answered; nil when there's no
// ranking (the control server restarted since the test) or nothing in
// it answered.
func (b *TelegramBot) dnsTopPicks(id string) []string {
	b.dnsTopMu.Lock()
	defer b.dnsTopMu.Unlock()
	var picks []string
	for _, r := range b.dnsTop[id] {
		if m := r.answeredMode(); m != "" {
			picks = append(picks, r.ID+":"+m)
		}
	}
	return picks
}

// parseDNSTestTop reads dnsTestTop's own TSV (id\tname\tdotMs\tdohMs,
// "-" for an unavailable protocol -- see dns.go's dashIfEmpty/msField).
// A malformed line is dropped rather than erroring the whole screen: the
// router side controls the format, so seeing one only means a version
// mismatch, not bad input to guard against.
func parseDNSTestTop(out string) []dnsTestTopRow {
	var rows []dnsTestTopRow
	for _, ln := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if ln == "" {
			continue
		}
		f := strings.Split(ln, "\t")
		if len(f) != 4 {
			continue
		}
		rows = append(rows, dnsTestTopRow{ID: f[0], Name: f[1], DoTMs: undash(f[2]), DoHMs: undash(f[3])})
	}
	return rows
}

func dnsTestTopText(id string, rows []dnsTestTopRow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "🧭 DNS %s — топ по задержке\n\n", id)
	for i, r := range rows {
		fmt.Fprintf(&b, "%d. %s — DoT %s, DoH %s\n", i+1, r.Name, msLabel(r.DoTMs), msLabel(r.DoHMs))
	}
	b.WriteString("\n«✅ Применить весь топ» — все сразу: роутер будет спрашивать их всех. " +
		"Или один — кнопкой с именем. Берутся только протоколы, что ответили в тесте. " +
		"Полный список и раздельный выбор DoT/DoH — «⬅️ Назад».")
	return b.String()
}

func msLabel(ms string) string {
	if ms == "" {
		return "—"
	}
	return ms + " мс"
}

func dnsTestTopKB(id string, rows []dnsTestTopRow) inlineKeyboard {
	var kbRows [][]inlineButton
	answered := 0
	for _, r := range rows {
		mode := r.answeredMode()
		if mode == "" {
			continue // nothing of it answered: nothing to apply
		}
		answered++
		kbRows = append(kbRows, []inlineButton{
			{Text: "☑️ " + r.Name, CallbackData: fmt.Sprintf("dna:%s:%s:%s", id, r.ID, mode)},
		})
	}
	if answered > 1 {
		all := []inlineButton{{Text: fmt.Sprintf("✅ Применить весь топ (%d)", answered), CallbackData: "dnall:" + id}}
		kbRows = append([][]inlineButton{all}, kbRows...)
	}
	kbRows = append(kbRows, []inlineButton{{Text: "⬅️ Назад", CallbackData: "dnsm:" + id}})
	return inlineKeyboard{InlineKeyboard: kbRows}
}

func (b *TelegramBot) openDNSProviderScreen(ctx context.Context, cb tgCallbackQuery, id, provID string) {
	p, ok := dnsupstream.Find(provID)
	if !ok {
		b.editCB(ctx, cb, "нет такого провайдера", dnsScreenKB(id))
		return
	}
	var txt strings.Builder
	fmt.Fprintf(&txt, "🧭 %s\n", p.Name)
	if p.Note != "" {
		fmt.Fprintf(&txt, "%s\n", p.Note)
	}
	txt.WriteString("\n")
	for _, t := range p.DoT {
		fmt.Fprintf(&txt, "DoT  %s  (sni %s)\n", t.IP, t.SNI)
	}
	for _, h := range p.DoH {
		fmt.Fprintf(&txt, "DoH  %s\n", h.URL)
	}
	txt.WriteString("\nЧто применить?")

	rows := [][]inlineButton{}
	if len(p.DoT) > 0 && len(p.DoH) > 0 {
		rows = append(rows, []inlineButton{
			{Text: "DoT", CallbackData: fmt.Sprintf("dna:%s:%s:dot", id, provID)},
			{Text: "DoH", CallbackData: fmt.Sprintf("dna:%s:%s:doh", id, provID)},
			{Text: "Оба", CallbackData: fmt.Sprintf("dna:%s:%s:both", id, provID)},
		})
	} else if len(p.DoT) > 0 {
		rows = append(rows, []inlineButton{{Text: "Применить (DoT)", CallbackData: fmt.Sprintf("dna:%s:%s:dot", id, provID)}})
	} else {
		rows = append(rows, []inlineButton{{Text: "Применить (DoH)", CallbackData: fmt.Sprintf("dna:%s:%s:doh", id, provID)}})
	}
	rows = append(rows, []inlineButton{{Text: "⬅️ Назад", CallbackData: "dnsm:" + id}})
	b.editCB(ctx, cb, txt.String(), inlineKeyboard{InlineKeyboard: rows})
}

// enqueueDNSAction runs one dns_* mutation then re-renders the 🧭 DNS
// screen with fresh state.
func (b *TelegramBot) enqueueDNSAction(ctx context.Context, cb tgCallbackQuery, id, action string, args []string) {
	chatID, msgID := cb.Message.Chat.ID, cb.Message.MessageID
	cmdID, err := b.Store.Enqueue(id, action, args)
	if err != nil {
		b.editCB(ctx, cb, "не поставлено в очередь: "+err.Error(), dnsScreenKB(id))
		return
	}
	b.editMessageText(ctx, chatID, msgID, fmt.Sprintf(dnsScreenBlurb, id, "⏳ …"), dnsScreenKB(id))
	b.inBackground(chatID, func() {
		head := "✅ готово"
		if res, ok := b.Store.AwaitResult(ctx, id, cmdID, b.resultTimeout()); !ok {
			head = "⌛ роутер не ответил"
		} else if res.Err != "" {
			head = "⚠️ " + res.Err
		} else if s := strings.TrimSpace(res.Output); s != "" {
			head = s
		}
		// pull fresh state
		state := head
		if nCmd, e := b.Store.Enqueue(id, ActionDNSShow, nil); e == nil {
			if nr, ok := b.Store.AwaitResult(ctx, id, nCmd, b.resultTimeout()); ok && nr.Err == "" {
				if s := strings.TrimSpace(nr.Output); s != "" {
					state = head + "\n\n" + s
				}
			}
		}
		b.editMessageText(ctx, chatID, msgID, fmt.Sprintf(dnsScreenBlurb, id, state), dnsScreenKB(id))
	})
}

// startDNSCustomWizard asks for DoT/DoH upstream lines to add by hand.
func (b *TelegramBot) startDNSCustomWizard(ctx context.Context, chatID int64, routerID string) {
	if !b.Store.HasRouter(routerID) {
		b.sendMessage(ctx, chatID, "нет такого роутера: "+routerID)
		return
	}
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizDNSCustom, routerID: routerID}
	b.wizardMu.Unlock()
	b.sendMessage(ctx, chatID, "🧭 DNS "+routerID+" — свои апстримы.\n\n"+
		"По одному в строке:\n"+
		"• DoH:  https://dns.example/dns-query\n"+
		"• DoT:  1.2.3.4 sni dns.example\n\n"+
		"Можно вперемешку. Отмена: /cancel")
}

// wizardDNSCustom classifies pasted lines into DoT pairs and DoH URLs and
// applies them (dns_set dot / dns_set doh).
func (b *TelegramBot) wizardDNSCustom(ctx context.Context, chatID int64, st *wizState, text string) {
	var dotPairs, dohURLs []string
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if strings.HasPrefix(ln, "https://") {
			dohURLs = append(dohURLs, strings.Fields(ln)[0])
			continue
		}
		f := strings.Fields(ln)
		switch {
		case len(f) == 3 && f[1] == "sni":
			dotPairs = append(dotPairs, f[0], f[2])
		case len(f) == 2:
			dotPairs = append(dotPairs, f[0], f[1])
		default:
			b.sendMessage(ctx, chatID, "не разобрал строку: "+ln+"\nФормат: «https://…» или «ip sni host». Ещё раз или /cancel")
			return
		}
	}
	if len(dotPairs) == 0 && len(dohURLs) == 0 {
		b.sendMessage(ctx, chatID, "пусто. Ещё раз или /cancel")
		return
	}
	b.wizardClear(chatID)

	var msgs []string
	if len(dotPairs) > 0 {
		out, answered, errText := b.enqueueAndWait(ctx, st.routerID, ActionDNSSet, []string{"dot", strings.Join(dotPairs, " ")})
		msgs = append(msgs, b.stepResult(st.routerID, answered, errText, strings.TrimSpace(out)))
	}
	if len(dohURLs) > 0 {
		out, answered, errText := b.enqueueAndWait(ctx, st.routerID, ActionDNSSet, []string{"doh", strings.Join(dohURLs, " ")})
		msgs = append(msgs, b.stepResult(st.routerID, answered, errText, strings.TrimSpace(out)))
	}
	b.sendMessage(ctx, chatID, strings.Join(msgs, "\n\n"))
}

// handleDNSCallback handles every dn* callback. Returns false if data
// isn't one of ours.
func (b *TelegramBot) handleDNSCallback(ctx context.Context, cb tgCallbackQuery, data string) bool {
	switch {
	case strings.HasPrefix(data, "dnsm:"):
		b.openDNSScreen(ctx, cb, strings.TrimPrefix(data, "dnsm:"))
	case strings.HasPrefix(data, "dnp:"):
		rest := strings.TrimPrefix(data, "dnp:")
		id, prov, ok := strings.Cut(rest, ":")
		if ok {
			b.openDNSProviderScreen(ctx, cb, id, prov)
		}
	case strings.HasPrefix(data, "dna:"):
		f := strings.Split(strings.TrimPrefix(data, "dna:"), ":")
		if len(f) != 3 {
			return true
		}
		b.enqueueDNSAction(ctx, cb, f[0], ActionDNSPreset, []string{f[1], f[2]})
	case strings.HasPrefix(data, "dntest:"):
		b.openDNSTestTopScreen(ctx, cb, strings.TrimPrefix(data, "dntest:"))
	case strings.HasPrefix(data, "dnall:"):
		id := strings.TrimPrefix(data, "dnall:")
		picks := b.dnsTopPicks(id)
		if len(picks) == 0 {
			b.editCB(ctx, cb, "🧭 DNS "+id+"\n\nРезультатов теста уже нет (сервер бота перезапускался) — нажми «📊 Проверить» ещё раз.", dnsScreenKB(id))
			return true
		}
		b.enqueueDNSAction(ctx, cb, id, ActionDNSPresetMulti, picks)
	case strings.HasPrefix(data, "dnoff:"):
		b.enqueueDNSAction(ctx, cb, strings.TrimPrefix(data, "dnoff:"), ActionDNSOff, nil)
	case strings.HasPrefix(data, "dncust:"):
		b.startDNSCustomWizard(ctx, cb.Message.Chat.ID, strings.TrimPrefix(data, "dncust:"))
	default:
		return false
	}
	return true
}
