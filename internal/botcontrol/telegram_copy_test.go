package botcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// fakeSettings is a program whose settings are the text of a file that begins with "copy".
type fakeSettings struct {
	mu       sync.Mutex
	made     error
	plan     string // what it says besides the file; "" -> there is nothing to do
	fails    error  // what the next restore fails with
	restored []string
	restarts int
	hold     chan struct{} // if not nil, a restore waits for it
}

func (s *fakeSettings) Make(context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return []byte("copy of all"), s.made
}

func (s *fakeSettings) Plan(_ context.Context, file []byte) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch text := string(file); {
	case !strings.HasPrefix(text, "copy"):
		return "", false, ErrNotACopy
	case strings.Contains(text, "damaged"):
		return "", false, errors.New("файл повреждён")
	case s.plan == "":
		return "взять нечего", false, nil
	default:
		return "Восстановить " + text + "? " + s.plan, true, nil
	}
}

func (s *fakeSettings) Restore(_ context.Context, file []byte) (string, func(), error) {
	s.mu.Lock()
	hold, err := s.hold, s.fails
	s.fails = nil
	s.mu.Unlock()
	if hold != nil {
		<-hold
	}
	if err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.restored = append(s.restored, string(file))
	return "♻️ перезапускаюсь", func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.restarts++
	}, nil
}

func (s *fakeSettings) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

// done is what has been restored, and how often the server was restarted.
func (s *fakeSettings) done() ([]string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.restored), s.restarts
}

func copyBot(t *testing.T) (*TelegramBot, *fakeTelegram, *fakeSettings) {
	t.Helper()
	srv, fake := newFakeTelegram(t)
	settings := &fakeSettings{plan: "Роутеры: Дом."}
	b := &TelegramBot{Token: "TOKEN", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL,
		Settings: settings, ServerURL: "https://bot.example.com:8443"}
	runBotInBackground(t, b)
	return b, fake, settings
}

// question waits for the message that asks about file, and returns its buttons.
func question(t *testing.T, fake *fakeTelegram, file string) (msgID int, yes, no string) {
	t.Helper()
	waitSent(t, fake, 5*time.Second, "Восстановить "+file+"?")
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, m := range slices.Backward(fake.sent) {
		if strings.Contains(m.Text, "Восстановить "+file+"?") {
			if len(m.Buttons) != 2 {
				t.Fatalf("buttons: %v", m.Buttons)
			}
			return m.MessageID, m.Buttons[0], m.Buttons[1]
		}
	}
	panic("unreachable")
}

func TestCopy_HandedOut(t *testing.T) {
	b, fake, settings := copyBot(t)
	fake.pushCallback(1, 7, "cpy")
	if m := fake.waitForText(t, 1, 7, "Роутеров на этом сервере ещё нет", "Пришли сюда файл"); m.hasButton("cpysend") {
		t.Error("it offers a copy of nothing")
	}
	mustRegister(t, b.Store, "home")
	fake.pushCallback(1, 7, "cpy")
	if m := fake.waitForText(t, 1, 7, "роутеры (1)", "никому его не пересылай"); !m.hasButton("cpysend") || strings.Contains(m.Text, "группы") {
		t.Errorf("screen: %+v", m)
	}

	settings.set(func() { settings.made = errors.New("no such file") })
	fake.pushCallback(1, 7, "cpysend")
	fake.waitForText(t, 1, 7, "Копия не получилась: no such file")
	settings.set(func() { settings.made = nil })
	fake.pushCallback(1, 7, "cpysend")
	fake.waitForText(t, 1, 7, "Копия отправлена")

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.documents) != 1 {
		t.Fatalf("documents: %+v", fake.documents)
	}
	doc := fake.documents[0]
	if doc.ChatID != 1 || doc.Content != "copy of all" || !strings.HasSuffix(doc.Name, ".json") || !strings.Contains(doc.Markup, `"cpyread"`) {
		t.Errorf("document: %+v", doc)
	}
	for _, part := range []string{"Роутеров: 1", "chat ID — 1.", StopServer, serverInstall, "A-запись домена bot.example.com", "никому не пересылай"} {
		if !strings.Contains(doc.Caption, part) {
			t.Errorf("no %q in the caption:\n%s", part, doc.Caption)
		}
	}
}

// A copy is not for a router, even if the dialog for its .conf is open.
func TestCopy_SentToTheSourceDialog(t *testing.T) {
	b, fake, _ := copyBot(t)
	mustRegister(t, b.Store, "home")
	fake.pushCallback(1, 7, "srcp:home")
	waitSent(t, fake, 5*time.Second, "vless://")
	fake.pushDocument(1, "f1", "a.json", []byte("copy A"))
	question(t, fake, "copy A")
	if n := b.Store.PendingCount("home"); n != 0 {
		t.Errorf("%d commands for the router", n)
	}
}

func TestCopy_NamesThoseThatDialAnIP(t *testing.T) {
	b, fake, _ := copyBot(t)
	for id, address := range map[string]string{"home": "bot.example.com:8443", "dacha": "198.51.100.7:8443", "flat": "198.51.100.7", "never": ""} {
		mustRegister(t, b.Store, id)
		b.Store.NoteDials(id, address)
	}
	fake.pushCallback(1, 7, "cpysend")
	fake.waitForText(t, 1, 7, "Копия отправлена", "подключены: dacha, flat.")
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if caption := fake.documents[0].Caption; !strings.Contains(caption, "подключённым по IP (2)") {
		t.Errorf("caption: %s", caption)
	}
}

func TestPoll_NotesTheAddress(t *testing.T) {
	store := newBotStore(t)
	token, err := store.AddRouter("home", "")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://bot.example.com:8443/agent/poll", nil)
	req.Header.Set(RouterIDHeader, "home")
	req.Header.Set("Authorization", "Bearer "+token)
	NewServer(ServerConfig{Store: store, Auth: store}).ServeHTTP(httptest.NewRecorder(), req)
	if got := store.Routers()[0].Dials; got != "bot.example.com:8443" {
		t.Errorf("address: %q", got)
	}
}

// What has not been begun when the server is stopped is for the next process.
func TestRun_StoppedInMidBatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			cancel()
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			mu.Lock()
			asked = append(asked, r.URL.Query().Get("offset"))
			mu.Unlock()
			tap := &tgCallbackQuery{Data: "menu", Message: &tgMessage{MessageID: 7, Chat: tgChat{ID: 1}}}
			_ = json.NewEncoder(w).Encode(tgGetUpdatesResponse{OK: true, Result: []tgUpdate{{UpdateID: 5, CallbackQuery: tap}, {UpdateID: 6, CallbackQuery: tap}}})
			return
		}
		_, _ = w.Write([]byte(`{"ok": true}`))
	}))
	defer srv.Close()
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL}
	_ = b.Run(ctx)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(asked, []string{"0", "6"}) {
		t.Errorf("getUpdates was asked for updates from %v, want 0 and then 6", asked)
	}
}

// Telegram takes 1024 units, and the end is about the keys.
func TestCopyCaption_Fits(t *testing.T) {
	for _, url := range []string{"https://198.51.100.7:8443", "https://" + strings.Repeat("long-label.", 9) + "example.com:8443"} {
		b := &TelegramBot{Store: newBotStore(t), ServerURL: url}
		mustRegister(t, b.Store, "home")
		b.Store.NoteDials("home", "198.51.100.7:8443")
		caption := b.copyCaption(-1001234567890123, time.Now())
		if n := len(utf16.Encode([]rune(caption))); n > 1000 || !strings.HasSuffix(caption, "не пересылай.") {
			t.Errorf("%s: %d units:\n%s", url, n, caption)
		}
	}
}

func TestCopyScreen_Group(t *testing.T) {
	b := &TelegramBot{Store: newBotStore(t)}
	mustRegister(t, b.Store, "home")
	if text, _ := b.copyScreen(-5); !strings.Contains(text, "все участники группы") {
		t.Errorf("screen: %s", text)
	}
}

func TestCopy_Restored(t *testing.T) {
	_, fake, settings := copyBot(t)
	fake.pushDocument(1, "f1", "settings.json", []byte("copy A"))
	msg, yes, _ := question(t, fake, "copy A")
	settings.set(func() { settings.hold = make(chan struct{}) })
	fake.pushCallback(1, msg, yes)
	fake.waitForText(t, 1, msg, "Восстанавливаю")
	fake.pushCallback(1, msg, yes) // twice
	time.Sleep(50 * time.Millisecond)
	close(settings.hold)
	fake.waitForText(t, 1, msg, "перезапускаюсь")
	fake.waitFor(t, 5*time.Second, "the restart", func() string {
		if _, n := settings.done(); n > 0 {
			return "yes"
		}
		return ""
	})
	if files, restarts := settings.done(); !slices.Equal(files, []string{"copy A"}) || restarts != 1 {
		t.Errorf("restored %v, %d restarts", files, restarts)
	}
	fake.pushCallback(1, msg, yes)
	fake.waitForText(t, 1, msg, "Этой копии у меня уже нет")
}

// Of two files, a button is about the one that it stands under.
func TestCopy_AnotherFileMeanwhile(t *testing.T) {
	_, fake, settings := copyBot(t)
	fake.pushDocument(1, "f1", "a.json", []byte("copy A"))
	msgA, yesA, _ := question(t, fake, "copy A")
	fake.pushDocument(1, "f2", "b.json", []byte("copy B"))
	msgB, yesB, noB := question(t, fake, "copy B")
	fake.pushCallback(1, msgA, yesA)
	fake.waitForText(t, 1, msgA, "Этой копии у меня уже нет")
	fake.pushCallback(1, msgB, noB)
	fake.waitForText(t, 1, msgB, "Ничего не изменено")
	fake.pushCallback(1, msgB, yesB)
	fake.waitForText(t, 1, msgB, "Этой копии у меня уже нет")
	if files, _ := settings.done(); len(files) > 0 {
		t.Errorf("restored %v", files)
	}
}

// What a yes would do is not what it was when the question was asked.
func TestCopy_PlanHasChanged(t *testing.T) {
	_, fake, settings := copyBot(t)
	fake.pushDocument(1, "f1", "a.json", []byte("copy A"))
	msg, yes, _ := question(t, fake, "copy A")
	settings.set(func() { settings.plan = "Только роутеры." })
	fake.pushCallback(1, msg, yes)
	asked := fake.waitForText(t, 1, msg, "спрошу ещё раз", "Только роутеры.")
	if files, _ := settings.done(); len(files) > 0 {
		t.Fatalf("restored %v", files)
	}
	settings.set(func() { settings.fails = errors.New("disk full") })
	fake.pushCallback(1, msg, asked.Buttons[0])
	failed := fake.waitForText(t, 1, msg, "Не получилось: disk full")
	fake.pushCallback(1, msg, failed.Buttons[0])
	fake.waitForText(t, 1, msg, "перезапускаюсь")
	if files, _ := settings.done(); !slices.Equal(files, []string{"copy A"}) {
		t.Errorf("restored %v", files)
	}

	fake.pushDocument(1, "f2", "c.json", []byte("copy C"))
	msg, yes, _ = question(t, fake, "copy C")
	settings.set(func() { settings.plan = "" })
	fake.pushCallback(1, msg, yes)
	fake.waitForText(t, 1, msg, "взять нечего")
}

func TestCopy_OtherFiles(t *testing.T) {
	_, fake, settings := copyBot(t)
	fake.pushDocument(1, "f1", "wg.conf", []byte("[Interface]"))
	waitSent(t, fake, 5*time.Second, "только как источник профиля")
	fake.pushDocument(1, "f2", "a.json", []byte("copy, damaged"))
	waitSent(t, fake, 5*time.Second, "Эта копия настроек не подходит: файл повреждён")
	settings.set(func() { settings.plan = "" })
	fake.pushDocument(1, "f3", "a.json", []byte("copy A"))
	waitSent(t, fake, 5*time.Second, "взять нечего")
}

// The button is under a file from long ago, of which Telegram says nothing.
func TestCopy_ButtonUnderTheFile(t *testing.T) {
	_, fake, _ := copyBot(t)
	fake.pushCallback(1, 7, "cpyread") // forwarding gives no document
	waitSent(t, fake, 5*time.Second, "прочитать не удалось")
	fake.setFile("old", []byte("copy A"))
	fake.mu.Lock()
	fake.forwards = "old"
	fake.mu.Unlock()
	fake.pushCallback(1, 7, "cpyread")
	question(t, fake, "copy A")
	fake.setFile("other", []byte("something"))
	fake.mu.Lock()
	fake.forwards = "other"
	fake.mu.Unlock()
	fake.pushCallback(1, 7, "cpyread")
	waitSent(t, fake, 5*time.Second, "нет копии настроек")
	if n := len(fake.deletedIDs()); n != 3 {
		t.Errorf("%d forwarded messages deleted, want 3", n)
	}
}

func TestWatchForRival(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, APIBase: srv.URL, CurrentVersion: "v0.32.142"}
	conflict := &apiError{method: "getUpdates", code: 409, description: "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running"}
	webhook := &apiError{method: "getUpdates", code: 409, description: "Conflict: can't use getUpdates method while webhook is active"}
	now := time.Now()
	expect := func(what string, want int) {
		t.Helper()
		settle(t, b)
		if got := len(fake.sentTexts()); got != want {
			t.Fatalf("%s: %d warnings, want %d", what, got, want)
		}
	}
	during := func(d time.Duration, err error) {
		for end := now.Add(d); now.Before(end); now = now.Add(10 * time.Second) {
			b.watchForRival(err, now)
		}
	}
	during(time.Minute, conflict)
	expect("a restart", 0)
	now = now.Add(10 * time.Minute)
	during(90*time.Second, conflict)
	expect("another one", 0)
	now = now.Add(10 * time.Minute)
	during(10*time.Minute, webhook)
	during(10*time.Minute, errors.New("timeout"))
	expect("other errors", 0)
	during(20*time.Minute, conflict)
	expect("two servers", 1)
	if text := fake.sentTexts()[0]; !strings.Contains(text, "0.32.142") || !strings.Contains(text, StopServer) {
		t.Errorf("warning: %s", text)
	}
	now = now.Add(13 * time.Hour)
	during(5*time.Minute, conflict)
	expect("still, the next day", 2)
}

// The server is restarted by the very tap that it has fetched last. The next process
// must not get that one again.
func TestRun_ConfirmsWhatItHasDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			cancel()
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			mu.Lock()
			asked = append(asked, r.URL.Query().Get("offset"))
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(tgGetUpdatesResponse{OK: true, Result: []tgUpdate{{UpdateID: 5,
				CallbackQuery: &tgCallbackQuery{Data: "menu", Message: &tgMessage{MessageID: 7, Chat: tgChat{ID: 1}}}}}})
			return
		}
		_, _ = w.Write([]byte(`{"ok": true}`))
	}))
	defer srv.Close()
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL}
	_ = b.Run(ctx)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(asked, []string{"0", "6"}) {
		t.Errorf("getUpdates was asked for updates from %v, want 0 and then 6", asked)
	}
}
