package botcontrol

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fleetBot is a server of version 0.32.131 with four routers: one behind, one
// behind and away, one up to date, one that has never connected.
func fleetBot(t *testing.T) (*TelegramBot, *fakeTelegram) {
	t.Helper()
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	for _, r := range []struct {
		id, name, agent string
		silent          time.Duration
	}{
		{"home", "Дом", "0.32.130", time.Second},
		{"dacha", "Дача", "0.32.128", 2 * time.Hour},
		{"office", "", "0.32.131", time.Second},
	} {
		if _, err := store.AddRouter(r.id, r.name); err != nil {
			t.Fatal(err)
		}
		store.SetStatus(r.id, "agent: "+r.agent+" (abc1234)\nvariant: full\n")
		store.state.Routers[r.id].LastPollAt = time.Now().Add(-r.silent)
	}
	mustRegister(t, store, "spare")
	return &TelegramBot{
		Token: "t", AllowedChats: map[int64]bool{1: true, 2: true}, Store: store, APIBase: srv.URL,
		SelfUpdatePath: filepath.Join(t.TempDir(), "update.request"), CurrentVersion: "0.32.131",
		fleetPoll: 5 * time.Millisecond,
	}, fake
}

func (f *fakeTelegram) sentTo(chatID int64) []sentMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sentMessage
	for _, m := range f.sent {
		if m.ChatID == chatID {
			out = append(out, m)
		}
	}
	return out
}

// shows is what the message says now.
func (f *fakeTelegram) shows(chatID int64, msgID int) sentMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range slices.Backward(f.edits) {
		if m.ChatID == chatID && m.MessageID == msgID {
			return m
		}
	}
	return sentMessage{}
}

func (f *fakeTelegram) waitForText(t *testing.T, chatID int64, msgID int, want ...string) sentMessage {
	t.Helper()
	f.waitFor(t, 5*time.Second, strings.Join(want, " + "), func() string {
		text := f.shows(chatID, msgID).Text
		for _, w := range want {
			if !strings.Contains(text, w) {
				return ""
			}
		}
		return text
	})
	return f.shows(chatID, msgID)
}

func TestServerStarted_AsksWhetherToUpdateTheAgents(t *testing.T) {
	b, fake := fleetBot(t)
	offered := b.ServerStarted(true)
	if want := map[string]string{"home": "0.32.131", "dacha": "0.32.131"}; !maps.Equal(offered, want) {
		t.Errorf("offered = %v, want %v", offered, want)
	}
	settle(t, b)
	for chat := range b.AllowedChats {
		sent := fake.sentTo(chat)
		if len(sent) != 1 {
			t.Fatalf("chat %d got %d messages, want the question alone", chat, len(sent))
		}
		for _, want := range []string{"на всех роутерах до 0.32.131?", "🟢 Дом — 0.32.130\n", "🔴 Дача — 0.32.128, не на связи", "Уже обновлены: office."} {
			if !strings.Contains(sent[0].Text, want) {
				t.Errorf("the question lacks %q:\n%s", want, sent[0].Text)
			}
		}
		if strings.Contains(sent[0].Text, "spare") {
			t.Errorf("the question names a router that has never connected:\n%s", sent[0].Text)
		}
		if !slices.Equal(sent[0].Buttons, []string{"updallyes", "updallno"}) {
			t.Errorf("buttons = %q", sent[0].Buttons)
		}
	}
}

func TestServerStarted_NothingToAsk(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(*TelegramBot)
		want    string // "" for no message
	}{
		"every agent is up to date": {func(b *TelegramBot) { b.CurrentVersion = "v0.32.128" }, "на роутерах уже 0.32.128"},
		"a development build":       {func(b *TelegramBot) { b.CurrentVersion = "dev" }, ""},
		"no routers":                {func(b *TelegramBot) { b.Store = newBotStore(t) }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			b, fake := fleetBot(t)
			tc.prepare(b)
			if offered := b.ServerStarted(true); len(offered) != 0 {
				t.Errorf("offered = %v", offered)
			}
			settle(t, b)
			sent := fake.sentTo(1)
			if tc.want == "" && len(sent) != 0 || tc.want != "" && (len(sent) != 1 || !strings.Contains(sent[0].Text, tc.want) || len(sent[0].Buttons) != 0) {
				t.Errorf("sent %+v, want %q", sent, tc.want)
			}
		})
	}
}

// "Обновить сервер" that finds nothing newer starts the same version again. The one
// who pressed it is told so and asked about the agents, and that only once.
func TestServerStarted_SameVersion(t *testing.T) {
	press := func(b *TelegramBot) { b.triggerServerUpdate(2) }
	for name, tc := range map[string]struct {
		before func(*TelegramBot)
		want   int // messages to chat 2
	}{
		"after the button":     {press, 2},
		"an ordinary restart":  {func(*TelegramBot) {}, 0},
		"the button, long ago": {func(b *TelegramBot) { press(b); age(t, b.SelfUpdatePath+serverUpdateBy) }, 0},
		"answered already":     {func(b *TelegramBot) { press(b); b.takeServerUpdateRequest() }, 0},
		"a chat that has been removed since": {func(b *TelegramBot) {
			press(b)
			delete(b.AllowedChats, 2)
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			b, fake := fleetBot(t)
			tc.before(b)
			b.ServerStarted(false)
			settle(t, b)
			sent := fake.sentTo(2)
			if len(sent) != tc.want || len(fake.sentTo(1)) != 0 {
				t.Fatalf("chat 2 got %+v, want %d messages; chat 1 got %+v, want none", sent, tc.want, fake.sentTo(1))
			}
			if tc.want > 0 && (!strings.Contains(sent[0].Text, "версия та же: 0.32.131") || !strings.Contains(sent[1].Text, "Обновить агенты")) {
				t.Errorf("sent %+v", sent)
			}
			if _, err := os.Stat(b.SelfUpdatePath + serverUpdateBy); !os.IsNotExist(err) {
				t.Error("the request is still there for the next restart")
			}
		})
	}
}

func age(t *testing.T, path string) {
	t.Helper()
	old := time.Now().Add(-serverUpdateWindow - time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateAll_No(t *testing.T) {
	b, fake := fleetBot(t)
	runBotInBackground(t, b)
	fake.pushCallback(1, 7, "updallno")
	fake.waitForText(t, 1, 7, "остаются как есть")
	if n := b.Store.PendingCount("home") + b.Store.PendingCount("dacha"); n != 0 {
		t.Errorf("%d commands queued after a no", n)
	}
}

func TestUpdateAll_FollowsEveryRouter(t *testing.T) {
	b, fake := fleetBot(t)
	runBotInBackground(t, b)
	fake.pushCallback(1, 7, "updallyes")
	fake.waitForText(t, 1, 7, "Обновляю агенты до 0.32.131", "Дом — ⏳", "Дача — 🔴 не на связи")
	if got := fake.shows(1, 7); strings.Contains(got.Text, "office") || strings.Contains(got.Text, "spare") || len(got.Buttons) != 0 {
		t.Errorf("the table = %+v, want only the routers that are behind, and no buttons yet", got)
	}

	// a double tap, and the same question in another chat
	fake.pushCallback(1, 7, "updallyes")
	fake.pushCallback(2, 8, "updallno")
	fake.waitForText(t, 2, 8, "Дом — ⏳")
	for id, want := range map[string]int{"home": 1, "dacha": 1, "office": 0, "spare": 0} {
		if n := b.Store.PendingCount(id); n != want {
			t.Errorf("%s has %d commands queued, want %d", id, n, want)
		}
	}

	cmd, err := b.Store.Dequeue("home")
	if err != nil || cmd == nil || cmd.Action != ActionSelfUpdate {
		t.Fatalf("home fetched %+v, %v", cmd, err)
	}
	b.Store.RecordResult("home", Result{CommandID: cmd.ID, Output: "обновление агента запущено"})
	fake.waitForText(t, 1, 7, "Дом — 🔄 обновляется")
	b.NotifyEvent("home", Event{Kind: "daemon_start", Text: "▶️ демон запущен"})
	b.Store.SetStatus("home", "agent: 0.32.131 (def5678)\n")
	fake.waitForText(t, 1, 7, "Дом — 🔄 0.32.131 установлен")
	b.NotifyEvent("home", Event{Kind: "self_update", Text: "✅ обновление 0.32.130 → 0.32.131: демон в эфире"})

	for chat, msg := range map[int64]int{1: 7, 2: 8} {
		got := fake.waitForText(t, chat, msg, "готово 1 из 2", "Дом — ✅ обновление 0.32.130 → 0.32.131", "Дача — 🔴 не на связи")
		if !slices.Equal(got.Buttons, []string{"routers", "menu"}) {
			t.Errorf("buttons = %q", got.Buttons)
		}
	}
	if sent := append(fake.sentTo(1), fake.sentTo(2)...); len(sent) != 0 {
		t.Errorf("sent %+v, want everything in the table", sent)
	}

	// The one that was away has kept its command, and has a message of its own.
	if cmd, _ := b.Store.Dequeue("dacha"); cmd == nil || cmd.Action != ActionSelfUpdate {
		t.Fatalf("dacha fetched %+v", cmd)
	}
	b.NotifyEvent("dacha", Event{Kind: "daemon_start", Text: "▶️ демон запущен"})
	b.NotifyEvent("dacha", Event{Kind: "self_update", Text: "✅ обновление 0.32.128 → 0.32.131: демон в эфире"})
	settle(t, b)
	if sent := fake.sentTo(1); len(sent) != 2 || !strings.Contains(sent[1].Text, "Дача") || !strings.Contains(sent[1].Text, "0.32.128 → 0.32.131") {
		t.Errorf("sent %+v, want the news of the router that has come back", sent)
	}
	b.Store.SetStatus("dacha", "agent: 0.32.131 (def5678)\n")

	// The question in another place, answered when there is nothing left to do.
	fake.pushCallback(2, 9, "updallyes")
	fake.waitForText(t, 2, 9, "обновлять не нужно")
}

func TestUpdateAll_EveryRouterIsDone(t *testing.T) {
	b, fake := fleetBot(t)
	if err := b.Store.RemoveRouter("dacha"); err != nil {
		t.Fatal(err)
	}
	fake.gone = map[int]bool{7: true} // the operator has deleted the question meanwhile
	runBotInBackground(t, b)
	fake.pushCallback(1, 7, "updallyes")
	fake.waitForReply(t, 5*time.Second)
	sent := fake.sentTo(1)
	if len(sent) != 1 || !strings.Contains(sent[0].Text, "Дом — ⏳") {
		t.Fatalf("sent %+v, want the table in a message of its own", sent)
	}
	b.NotifyEvent("home", Event{Kind: "self_update", Text: "✅ обновление 0.32.130 → 0.32.131: демон в эфире"})
	fake.waitForText(t, 1, sent[0].MessageID, "✅ Агенты обновлены.", "Дом — ✅ обновление")
	if n := len(fake.sentTo(1)); n != 1 {
		t.Errorf("%d messages, want the same one to go on", n)
	}
}

// A failure that passes is no reason for a second table, and not for losing the
// last one either, even if that comes at the end of the time for the whole run.
func TestUpdateAll_EditFailsForAWhile(t *testing.T) {
	for name, started := range map[string]time.Time{
		"while it runs": time.Now(),
		"at the end":    time.Now().Add(-selfUpdateMsgMaxAge - time.Second),
	} {
		t.Run(name, func(t *testing.T) {
			b, fake := fleetBot(t)
			b.initClient()
			fake.busy = 3
			row := &fleetRow{id: "home", name: "Дом"}
			row.cmd, _ = b.Store.EnqueueOnce("home", ActionSelfUpdate)
			if _, err := b.Store.Dequeue("home"); err != nil {
				t.Fatal(err)
			}
			b.fleet = &fleetUpdate{started: started, rows: []*fleetRow{row}, views: []*fleetView{{chatID: 1, msgID: 7}}}
			done := make(chan struct{})
			f := b.fleet
			go func() { b.followFleet(t.Context(), f); close(done) }()
			want := "Дом — ⌛ ответа нет"
			if name == "while it runs" {
				fake.waitForText(t, 1, 7, "Дом — 🔄 обновляется")
				b.NotifyEvent("home", Event{Kind: "self_update", Text: "✅ готово"})
				want = "Дом — ✅ готово"
			}
			got := fake.waitForText(t, 1, 7, want)
			<-done
			if len(got.Buttons) == 0 || len(fake.sentTo(1)) != 0 {
				t.Errorf("buttons %q, new messages %+v; want the last table in the same message", got.Buttons, fake.sentTo(1))
			}
		})
	}
}

func TestFleetLine(t *testing.T) {
	for name, tc := range map[string]struct {
		fetched bool
		result  *Result
		agent   string
		silent  time.Duration
		late    bool
		want    string
		final   bool
	}{
		"waits for its poll":          {want: "⏳ в очереди"},
		"never fetches it":            {late: true, want: "⌛ на связи, но команду", final: true},
		"is away":                     {silent: time.Hour, want: "🔴 не на связи", final: true},
		"has fetched it":              {fetched: true, want: "🔄 обновляется"},
		"is down while it updates":    {fetched: true, silent: time.Hour, want: "🔄 обновляется"},
		"refuses":                     {fetched: true, result: &Result{Err: "обновление уже выполняется"}, want: "⚠️ обновление уже выполняется", final: true},
		"has started":                 {fetched: true, result: &Result{Output: "запущено"}, want: "🔄 обновляется"},
		"has restarted before that":   {fetched: true, result: &Result{Err: "чем кончилось, неизвестно", lost: true}, want: "🔄 обновляется"},
		"runs the new version":        {fetched: true, agent: "0.32.131", want: "🔄 0.32.131 установлен"},
		"runs it, and that was all":   {fetched: true, agent: "0.32.131", late: true, want: "✅ 0.32.131", final: true},
		"is still the same after all": {fetched: true, late: true, want: "⌛ ответа нет", final: true},
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := fleetBot(t)
			row := &fleetRow{id: "home"}
			row.cmd, _ = b.Store.EnqueueOnce("home", ActionSelfUpdate)
			if tc.fetched {
				_, _ = b.Store.Dequeue("home")
			}
			if tc.result != nil {
				tc.result.CommandID = row.cmd
				b.Store.RecordResult("home", *tc.result)
			}
			if tc.agent != "" {
				b.Store.SetStatus("home", "agent: "+tc.agent+" (def5678)\n")
			}
			b.Store.state.Routers["home"].LastPollAt = time.Now().Add(-tc.silent)
			i := slices.IndexFunc(b.Store.Routers(), func(r RouterInfo) bool { return r.ID == "home" })
			line, final := b.fleetLine(row, b.Store.Routers()[i], tc.late)
			if !strings.HasPrefix(line, tc.want) || final != tc.final {
				t.Errorf("fleetLine = %q, %v; want %q…, %v", line, final, tc.want, tc.final)
			}
		})
	}
}
