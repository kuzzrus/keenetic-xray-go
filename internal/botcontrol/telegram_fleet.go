package botcontrol

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
)

// This file is "update the agents on all routers": the question the bot asks once
// the server itself has been updated, and the table that a "yes" turns it into.

const (
	// serverUpdateBy is what the name of the file with the chat that has asked for
	// a server update adds to TelegramBot.SelfUpdatePath.
	serverUpdateBy = ".by"
	// serverUpdateWindow is how long after that a new process may still be what
	// came of it: the systemd unit gives an update 15 minutes.
	serverUpdateWindow = 20 * time.Minute
	// defaultFleetPoll is how often the table looks for news.
	defaultFleetPoll = 2 * time.Second
)

// fleetUpdate is an "update all" under way. There is one at a time: another "yes",
// from a double tap or from another chat, joins the one that runs.
type fleetUpdate struct {
	started time.Time
	rows    []*fleetRow
	views   []*fleetView
}

// fleetRow is one router in it.
type fleetRow struct {
	id, name string
	cmd      string // ID of its self_update command
	said     string // the outcome, once there is one
}

// fleetView is a message that shows the table.
type fleetView struct {
	chatID int64
	msgID  int
	shown  string
}

// ServerStarted has a new process of the server ask whether the agents on the
// routers are to be updated too. updated says that this is another version than
// before. An update that has found nothing newer looks like any other restart, but
// the chat that asked for it has left its number (triggerServerUpdate) and gets an
// answer; any other restart is nobody's business.
//
// It returns the version it has offered to each router, for AppUpdateWatcher not to
// say the same again.
func (b *TelegramBot) ServerStarted(updated bool) map[string]string {
	b.initClient()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	by := b.takeServerUpdateRequest()
	var chats []int64
	switch {
	case updated:
		for chat := range b.AllowedChats {
			chats = append(chats, chat)
		}
	case by != 0:
		b.sendMessage(ctx, by, "🔄 Сервер перезапущен, версия та же: "+bareVersion(b.CurrentVersion))
		chats = []int64{by}
	default:
		return nil
	}

	behind, current := b.agentsBehind()
	if len(behind) == 0 {
		if len(current) > 0 {
			for _, chat := range chats {
				b.sendMessage(ctx, chat, b.nothingToUpdate())
			}
		}
		return nil
	}
	offered := map[string]string{}
	for _, chat := range chats {
		if b.sendMessageKB(ctx, chat, b.updateAllText(behind, current), updateAllKB()) == 0 {
			continue // not delivered
		}
		for _, r := range behind {
			offered[r.ID] = b.CurrentVersion
		}
	}
	return offered
}

// takeServerUpdateRequest returns the chat that asked for the server update this
// process has come out of, 0 if none did. It is good for one answer.
func (b *TelegramBot) takeServerUpdateRequest() int64 {
	path := b.SelfUpdatePath + serverUpdateBy
	fi, err := os.Stat(path)
	if b.SelfUpdatePath == "" || err != nil {
		return 0
	}
	data, _ := os.ReadFile(path)
	_ = os.Remove(path)
	chat, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || !b.AllowedChats[chat] || time.Since(fi.ModTime()) > serverUpdateWindow {
		return 0
	}
	return chat
}

// agentsBehind are the routers with an older agent than this server's version, or
// with one of unknown version, and those that need no update. A router that has
// never connected is in neither: its agent is yet to be installed.
func (b *TelegramBot) agentsBehind() (behind, current []RouterInfo) {
	if !updatecheck.IsVersion(b.CurrentVersion) {
		return nil, nil // a development build has nothing to compare with
	}
	for _, r := range b.Store.Routers() {
		switch {
		case r.LastPollAt.IsZero():
		case b.upToDate(agentVersionFromStatus(r.LastStatus)):
			current = append(current, r)
		default:
			behind = append(behind, r)
		}
	}
	return behind, current
}

// upToDate reports whether an agent of that version is as new as this server.
func (b *TelegramBot) upToDate(agent string) bool {
	return updatecheck.IsVersion(agent) && updatecheck.CompareVersions(agent, b.CurrentVersion) >= 0
}

func (b *TelegramBot) nothingToUpdate() string {
	return "Агенты обновлять не нужно: на роутерах уже " + bareVersion(b.CurrentVersion) + "."
}

func (b *TelegramBot) updateAllText(behind, current []RouterInfo) string {
	var s strings.Builder
	s.WriteString("Обновить агенты на всех роутерах до " + bareVersion(b.CurrentVersion) + "?\n\n")
	for _, r := range behind {
		agent := agentVersionFromStatus(r.LastStatus)
		if agent == "" {
			agent = "версия неизвестна"
		}
		s.WriteString(routerDot(r.LastPollAt) + " " + shortName(r) + " — " + bareVersion(agent))
		if !routerOnline(r.LastPollAt) {
			s.WriteString(", не на связи: обновится, когда появится")
		}
		s.WriteString("\n")
	}
	if len(current) > 0 {
		var names []string
		for _, r := range current {
			names = append(names, shortName(r))
		}
		s.WriteString("\nУже обновлены: " + strings.Join(names, ", ") + ".\n")
	}
	s.WriteString("\nПрограмма переустановится, и демон перезапустится: туннель ненадолго прервётся.")
	return s.String()
}

func updateAllKB() inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "🔁 Да, обновить", CallbackData: "updallyes"}, {Text: "Нет", CallbackData: "updallno"}},
	}}
}

func afterUpdateAllKB() inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "📡 Роутеры", CallbackData: "routers"}, {Text: "🏠 Меню", CallbackData: "menu"}},
	}}
}

// updateAllYes queues the update for every router that is behind by now and turns
// the question into the table.
func (b *TelegramBot) updateAllYes(ctx context.Context, cb tgCallbackQuery) {
	if b.joinFleetUpdate(cb) {
		return
	}
	behind, _ := b.agentsBehind()
	if len(behind) == 0 {
		b.editCB(ctx, cb, b.nothingToUpdate(), afterUpdateAllKB())
		return
	}
	f := &fleetUpdate{
		started: time.Now(),
		views:   []*fleetView{{chatID: cb.Message.Chat.ID, msgID: cb.Message.MessageID}},
	}
	for _, r := range behind {
		row := &fleetRow{id: r.ID, name: shortName(r)}
		var err error
		if row.cmd, err = b.Store.EnqueueOnce(r.ID, ActionSelfUpdate); err != nil {
			row.said = "⚠️ не поставлено в очередь: " + err.Error()
		}
		f.rows = append(f.rows, row)
	}
	b.fleetMu.Lock()
	b.fleet = f
	b.fleetMu.Unlock()
	b.inBackground(cb.Message.Chat.ID, func() { b.followFleet(ctx, f) })
}

// updateAllNo leaves the agents alone, unless another chat has said yes already.
func (b *TelegramBot) updateAllNo(ctx context.Context, cb tgCallbackQuery) {
	if b.joinFleetUpdate(cb) {
		return
	}
	b.editCB(ctx, cb, "Хорошо, агенты остаются как есть.\nОбновить потом: 📡 Роутеры → роутер → 🔁 Обновить агент.", afterUpdateAllKB())
}

// joinFleetUpdate has the tapped message show the "update all" that is under way,
// and reports whether there is one.
func (b *TelegramBot) joinFleetUpdate(cb tgCallbackQuery) bool {
	b.fleetMu.Lock()
	defer b.fleetMu.Unlock()
	if b.fleet == nil {
		return false
	}
	chat, msg := cb.Message.Chat.ID, cb.Message.MessageID
	if !slices.ContainsFunc(b.fleet.views, func(v *fleetView) bool { return v.chatID == chat && v.msgID == msg }) {
		b.fleet.views = append(b.fleet.views, &fleetView{chatID: chat, msgID: msg})
	}
	return true
}

// followFleet keeps the table up to date until it has nothing left to wait for.
func (b *TelegramBot) followFleet(ctx context.Context, f *fleetUpdate) {
	every := b.fleetPoll
	if every <= 0 {
		every = defaultFleetPoll
	}
	var (
		text   string
		over   bool
		overAt time.Time
		views  []*fleetView
		kb     inlineKeyboard
	)
	look := func() {
		b.fleetMu.Lock()
		defer b.fleetMu.Unlock()
		if text, over = b.fleetTable(f); over {
			b.fleet = nil // what a router says from now on is a message of its own again
			kb = afterUpdateAllKB()
			overAt = time.Now()
		}
		views = slices.Clone(f.views)
	}
	defer func() { // a table that nobody follows must not take in the next "yes"
		b.fleetMu.Lock()
		defer b.fleetMu.Unlock()
		if b.fleet == f {
			b.fleet = nil
		}
	}()
	for {
		if !over {
			look()
		}
		shown := true
		for _, v := range views {
			shown = b.showFleetTable(ctx, v, text, kb) && shown
		}
		if over && (shown || time.Since(overAt) > selfUpdateMsgMaxAge) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// showFleetTable puts the table into the message, or into a new one if that is
// gone, and reports whether it is there now. Any other failure is for the next
// try: a new message would leave the old one behind with a table that has stopped.
func (b *TelegramBot) showFleetTable(ctx context.Context, v *fleetView, text string, kb inlineKeyboard) bool {
	if v.shown == text {
		return true
	}
	ok, refused := b.tryEditMessageText(ctx, v.chatID, v.msgID, text, kb)
	if !ok {
		if !refused {
			return false
		}
		id := b.sendMessageKB(ctx, v.chatID, text, kb)
		if id == 0 {
			return false
		}
		b.fleetMu.Lock() // joinFleetUpdate looks at it
		v.msgID = id
		b.fleetMu.Unlock()
	}
	v.shown = text
	return true
}

// fleetTable is the table's text, and whether that is its last. Caller must hold
// b.fleetMu.
func (b *TelegramBot) fleetTable(f *fleetUpdate) (text string, over bool) {
	routers := map[string]RouterInfo{}
	for _, r := range b.Store.Routers() {
		routers[r.ID] = r
	}
	late := time.Since(f.started) > selfUpdateMsgMaxAge
	over = true
	good, lines := 0, ""
	for _, row := range f.rows {
		r, registered := routers[row.id]
		line, final := "роутер удалён из списка", true
		if registered {
			line, final = b.fleetLine(row, r, late)
		}
		if strings.HasPrefix(line, "✅") {
			good++
		}
		over = over && final
		lines += "\n" + row.name + " — " + line
	}
	switch {
	case !over:
		text = "🔁 Обновляю агенты до " + bareVersion(b.CurrentVersion) + ", результат появится здесь же.\n"
	case good == len(f.rows):
		text = "✅ Агенты обновлены.\n"
	default:
		text = fmt.Sprintf("🔁 Обновление агентов: готово %d из %d.\n", good, len(f.rows))
	}
	return text + lines, over
}

// fleetLine is how far the router has got, and whether there is no point in waiting
// for more. late is when there never is.
func (b *TelegramBot) fleetLine(row *fleetRow, r RouterInfo, late bool) (line string, final bool) {
	if row.said != "" {
		return row.said, true
	}
	// A lost answer is no bad sign here: the update restarts the program.
	if res := b.Store.ResultFor(row.id, row.cmd); res != nil && res.Err != "" && !res.lost {
		row.said = "⚠️ " + res.Err
		return row.said, true
	}
	queued := b.Store.Queued(row.id, row.cmd)
	agent := agentVersionFromStatus(r.LastStatus)
	switch {
	case queued && !routerOnline(r.LastPollAt):
		// It finds the command when it is back, and reports by itself then.
		return "🔴 не на связи: обновится, когда появится", true
	case queued && late:
		return "⌛ на связи, но команду так и не забрал", true
	case queued:
		return "⏳ в очереди", false
	case b.upToDate(agent) && late:
		return "✅ " + bareVersion(agent), true
	case b.upToDate(agent):
		// The new agent runs, but has yet to see whether its tunnel does.
		return "🔄 " + bareVersion(agent) + " установлен, проверяю туннель…", false
	case late:
		return "⌛ ответа нет, подробности — 📜 Логи в карточке роутера", true
	}
	return "🔄 обновляется…", false
}

// fleetReport puts the outcome of its update that a router has sent into the table,
// and reports whether there is one with this router in it.
func (b *TelegramBot) fleetReport(routerID, text string) bool {
	b.fleetMu.Lock()
	defer b.fleetMu.Unlock()
	row := b.fleetRowLocked(routerID)
	if row == nil {
		return false
	}
	row.said = text
	return true
}

// fleetUpdating reports whether the router is being updated along with the others.
// Its daemon restarts then, and that is no news.
func (b *TelegramBot) fleetUpdating(routerID string) bool {
	b.fleetMu.Lock()
	defer b.fleetMu.Unlock()
	row := b.fleetRowLocked(routerID)
	return row != nil && row.said == ""
}

func (b *TelegramBot) fleetRowLocked(routerID string) *fleetRow {
	if b.fleet == nil {
		return nil
	}
	for _, row := range b.fleet.rows {
		if row.id == routerID {
			return row
		}
	}
	return nil
}

// shortName is what the operator calls the router.
func shortName(r RouterInfo) string {
	if r.Name != "" {
		return r.Name
	}
	return r.ID
}

// bareVersion is v without the "v" that only the names of releases have: the server
// and the agents say 0.32.130 of themselves.
func bareVersion(v string) string { return strings.TrimPrefix(v, "v") }
