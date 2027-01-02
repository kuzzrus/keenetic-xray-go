package botcontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTelegram is a minimal stand-in for the real Telegram Bot API:
// getUpdates returns queued updates once (then blanks until the test
// pushes more); sendMessage / editMessageText record what the bot did so
// tests can assert on replies and in-place menu edits.
type fakeTelegram struct {
	mu sync.Mutex
	// documents is every sendDocument upload.
	documents []sentDocument

	updates  []tgUpdate
	sent     []sentMessage
	edits    []sentMessage
	nextMsg  int
	updateID int64
	files    map[string][]byte // file_id -> content, for getFile + download
	forwards string            // the file_id in a message that is forwarded
	// deleted is every message_id the bot asked to delete; deleteFails
	// makes deleteMessage fail the way it does in a group where the bot
	// has no admin right.
	deleted     []int
	deleteFails bool
	// gone is every message_id that can no longer be edited.
	gone map[int]bool
	// busy is how many more edits are turned away with a 429.
	busy int
	// refuse, when set, is the status (0 for none) and the pause in seconds that
	// sendMessage to a chat is answered with.
	refuse func(chatID int64) (status, retryAfter int)
}

// sentDocument is one sendDocument upload.
type sentDocument struct {
	ChatID  int64
	Name    string
	Caption string
	Content string
	Markup  string // the keyboard, as it was sent
}

type sentMessage struct {
	ChatID    int64
	MessageID int
	Text      string
	Buttons   []string // flattened callback_data of the inline keyboard, if any
	ParseMode string
}

func flattenKB(markup *inlineKeyboard) []string {
	if markup == nil {
		return nil
	}
	var out []string
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			out = append(out, btn.CallbackData)
		}
	}
	return out
}

func (m sentMessage) hasButton(data string) bool {
	for _, b := range m.Buttons {
		if b == data {
			return true
		}
	}
	return false
}

func newFakeTelegram(t *testing.T) (*httptest.Server, *fakeTelegram) {
	t.Helper()
	f := &fakeTelegram{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// File downloads live on a differently-shaped path than every
		// other Bot API call (.../file/bot<token>/<file_path> instead of
		// .../bot<token>/<method>, see TelegramBot.downloadFile) and
		// return raw bytes, not JSON -- handled before the JSON-response
		// switch below.
		if strings.Contains(r.URL.Path, "/file/bot") {
			rest := r.URL.Path[strings.Index(r.URL.Path, "/file/bot")+len("/file/bot"):]
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				f.mu.Lock()
				content := f.files[rest[i+1:]]
				f.mu.Unlock()
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(content)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			f.mu.Lock()
			pending := f.updates
			f.updates = nil
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(tgGetUpdatesResponse{OK: true, Result: pending})
		case strings.HasSuffix(r.URL.Path, "/getFile"):
			var body struct {
				FileID string `json:"file_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			// file_path == file_id keeps this fake simple; the download
			// branch above just looks it back up in f.files.
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"file_id": body.FileID, "file_path": body.FileID}})
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			file, hdr, err := r.FormFile("document")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			content, _ := io.ReadAll(file)
			chatID, _ := strconv.ParseInt(r.FormValue("chat_id"), 10, 64)
			f.mu.Lock()
			f.documents = append(f.documents, sentDocument{ChatID: chatID, Name: hdr.Filename, Caption: r.FormValue("caption"), Content: string(content), Markup: r.FormValue("reply_markup")})
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var body struct {
				ChatID      int64           `json:"chat_id"`
				Text        string          `json:"text"`
				ParseMode   string          `json:"parse_mode"`
				ReplyMarkup *inlineKeyboard `json:"reply_markup"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			if f.refuse != nil {
				if status, pause := f.refuse(body.ChatID); status != 0 {
					f.mu.Unlock()
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": status, "description": "no", "parameters": map[string]any{"retry_after": pause}})
					return
				}
			}
			f.nextMsg++
			id := f.nextMsg
			f.sent = append(f.sent, sentMessage{ChatID: body.ChatID, MessageID: id, Text: body.Text, Buttons: flattenKB(body.ReplyMarkup), ParseMode: body.ParseMode})
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": id}})
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			var body struct {
				ChatID      int64           `json:"chat_id"`
				MessageID   int             `json:"message_id"`
				Text        string          `json:"text"`
				ReplyMarkup *inlineKeyboard `json:"reply_markup"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			if f.gone[body.MessageID] {
				f.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: message to edit not found"})
				return
			}
			if f.busy > 0 {
				f.busy--
				f.mu.Unlock()
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 429, "description": "Too Many Requests: retry after 1"})
				return
			}
			f.edits = append(f.edits, sentMessage{ChatID: body.ChatID, MessageID: body.MessageID, Text: body.Text, Buttons: flattenKB(body.ReplyMarkup)})
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": body.MessageID}})
		case strings.HasSuffix(r.URL.Path, "/forwardMessage"):
			f.mu.Lock()
			f.nextMsg++
			result := map[string]any{"message_id": f.nextMsg}
			if f.forwards != "" {
				result["document"] = map[string]any{"file_id": f.forwards}
			}
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result})
		case strings.HasSuffix(r.URL.Path, "/deleteMessage"):
			var body struct {
				MessageID int `json:"message_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.deleted = append(f.deleted, body.MessageID)
			fails := f.deleteFails
			f.mu.Unlock()
			if fails {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "description": "Bad Request: message can't be deleted"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		default: // answerCallbackQuery, setMyCommands, ...
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, f
}

func (f *fakeTelegram) push(chatID int64, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateID++
	f.updates = append(f.updates, tgUpdate{UpdateID: f.updateID, Message: &tgMessage{Chat: tgChat{ID: chatID}, Text: text}})
}

// pushMessage is push with an explicit message_id, for a test that needs
// to see which message the bot acted on.
func (f *fakeTelegram) pushMessage(chatID int64, messageID int, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateID++
	f.updates = append(f.updates, tgUpdate{UpdateID: f.updateID, Message: &tgMessage{MessageID: messageID, Chat: tgChat{ID: chatID}, Text: text}})
}

func (f *fakeTelegram) deletedIDs() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.deleted...)
}

// setFile registers content Telegram should serve for fileID via
// getFile + download.
func (f *fakeTelegram) setFile(fileID string, content []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.files == nil {
		f.files = map[string][]byte{}
	}
	f.files[fileID] = content
}

// pushDocument queues an incoming message carrying a file attachment
// (no text) -- registers content under fileID first, so the bot's own
// getFile + download round trip resolves to it.
func (f *fakeTelegram) pushDocument(chatID int64, fileID, fileName string, content []byte) {
	f.setFile(fileID, content)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateID++
	f.updates = append(f.updates, tgUpdate{
		UpdateID: f.updateID,
		Message:  &tgMessage{Chat: tgChat{ID: chatID}, Document: &tgDocument{FileID: fileID, FileName: fileName}},
	})
}

func (f *fakeTelegram) pushCallback(chatID int64, messageID int, data string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateID++
	f.updates = append(f.updates, tgUpdate{
		UpdateID: f.updateID,
		CallbackQuery: &tgCallbackQuery{
			ID:      fmt.Sprintf("cb-%d", f.updateID),
			Message: &tgMessage{MessageID: messageID, Chat: tgChat{ID: chatID}},
			Data:    data,
		},
	})
}

func (f *fakeTelegram) lastSent(t *testing.T) sentMessage {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		t.Fatal("no message was sent")
	}
	return f.sent[len(f.sent)-1]
}

func (f *fakeTelegram) lastEdit(t *testing.T) sentMessage {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.edits) == 0 {
		t.Fatal("no message was edited")
	}
	return f.edits[len(f.edits)-1]
}

func (f *fakeTelegram) sentTexts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.sent))
	for i, m := range f.sent {
		out[i] = m.Text
	}
	return out
}

// waitFor polls fn every 10ms until it returns a non-empty string or the
// timeout elapses.
func (f *fakeTelegram) waitFor(t *testing.T, timeout time.Duration, what string, fn func() string) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s := fn(); s != "" {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
	return ""
}

func (f *fakeTelegram) waitForReply(t *testing.T, timeout time.Duration) string {
	t.Helper()
	return f.waitFor(t, timeout, "a bot reply", func() string {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.sent) == 0 {
			return ""
		}
		return f.sent[len(f.sent)-1].Text
	})
}

func (f *fakeTelegram) waitForEditContaining(t *testing.T, timeout time.Duration, want string) string {
	t.Helper()
	return f.waitFor(t, timeout, "an edit containing "+want, func() string {
		f.mu.Lock()
		defer f.mu.Unlock()
		for i := len(f.edits) - 1; i >= 0; i-- {
			if strings.Contains(f.edits[i].Text, want) {
				return f.edits[i].Text
			}
		}
		return ""
	})
}

func TestTelegramBot_NotifyServer_ReachesEveryAllowedChat(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true, 2: true}, APIBase: srv.URL}

	b.NotifyServer("✅ Сервер обновлён: 0.6.1 → 0.6.2")
	settle(t, b)

	texts := fake.sentTexts()
	got := 0
	for _, tx := range texts {
		if tx == "✅ Сервер обновлён: 0.6.1 → 0.6.2" {
			got++
		}
	}
	if got != 2 {
		t.Errorf("exact message sent to %d chats, want 2 (one per allowed chat, unprefixed)", got)
	}
}

// TestTruncateForTelegram is BOT-05's core regression test: Telegram
// rejects a message over its 4096-char text limit outright. Confirms
// short text passes through untouched, and over-limit text is cut down
// to (well under) the real limit with a visible marker rather than
// staying oversized and silently failing at the API layer.
func TestTruncateForTelegram(t *testing.T) {
	short := "лог пуст"
	if got := truncateForTelegram(short); got != short {
		t.Errorf("short text changed: got %q", got)
	}

	long := strings.Repeat("a", telegramTextLimit+500)
	got := truncateForTelegram(long)
	if n := len([]rune(got)); n > telegramTextLimit {
		t.Errorf("truncated text is %d runes, want <= %d", n, telegramTextLimit)
	}
	if !strings.Contains(got, "обрезано") {
		t.Errorf("truncated text has no truncation marker: %q...", got[:80])
	}
	if !strings.HasPrefix(got, strings.Repeat("a", 100)) {
		t.Error("truncation dropped the start of the text instead of the tail")
	}
}

// TestTelegramBot_Send_TruncatesOverLongMessages is BOT-05's integration
// check: a genuinely oversized message (mirroring an unbounded daemonLog
// tail) posted through the real send() path must arrive at the Telegram
// API already within the length limit, not rejected server-side with
// nothing shown in the chat.
func TestTelegramBot_Send_TruncatesOverLongMessages(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, APIBase: srv.URL}
	b.initClient()

	huge := strings.Repeat("log line\n", 1000) // ~9000 chars, over the limit
	b.send(context.Background(), 1, huge, inlineKeyboard{}, "")

	texts := fake.sentTexts()
	if len(texts) != 1 {
		t.Fatalf("sent %d messages, want 1", len(texts))
	}
	if n := len([]rune(texts[0])); n > telegramTextLimit {
		t.Errorf("message actually posted to the API is %d runes, want <= %d", n, telegramTextLimit)
	}
}

func newBotStore(t *testing.T) *Store {
	t.Helper()
	store, err := LoadStore("")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	return store
}

func mustRegister(t *testing.T, store *Store, id string) {
	t.Helper()
	if _, err := store.AddRouter(id, ""); err != nil {
		t.Fatalf("AddRouter(%q): %v", id, err)
	}
}

func runBotInBackground(t *testing.T, bot *TelegramBot) context.CancelFunc {
	t.Helper()
	if bot.StopGrace == 0 {
		// A test ends with answers still waiting for routers that are not
		// there; what a stop does with them is telegram_stop_test.go's.
		bot.StopGrace = 20 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = bot.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel
}

func TestTelegramBot_UnauthorizedChatIsIgnored(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token:        "test-token",
		AllowedChats: map[int64]bool{1: true},
		Store:        store,
		APIBase:      srv.URL,
	}
	runBotInBackground(t, bot)

	fake.push(999, "/status router-1") // chat 999 is not allowlisted
	time.Sleep(200 * time.Millisecond)
	if texts := fake.sentTexts(); len(texts) != 0 {
		t.Errorf("bot replied to an unauthorized chat: %v", texts)
	}
}

func TestTelegramBot_Help(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token:        "test-token",
		AllowedChats: map[int64]bool{1: true},
		Store:        store,
		APIBase:      srv.URL,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/help")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "/status") {
		t.Errorf("help reply = %q, want it to mention /status", reply)
	}
}

func TestTelegramBot_MenuCommandWithBotSuffix(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL}
	runBotInBackground(t, bot)

	// Telegram appends @botname to commands in group chats.
	fake.push(1, "/menu@keenetic_bot")
	fake.waitForReply(t, 3*time.Second)
	if !fake.lastSent(t).hasButton("routers") {
		t.Errorf("/menu@bot did not open the menu: %v", fake.lastSent(t))
	}
}

func TestTelegramBot_RoutersCommandWithBotSuffix(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/routers@keenetic_bot")
	if reply := fake.waitForReply(t, 3*time.Second); !strings.Contains(reply, "/add_router") {
		t.Errorf("/routers@bot = %q", reply)
	}
}

func TestHTMLPre(t *testing.T) {
	if got := htmlPre("cmd <адрес> & x"); got != "<pre>cmd &lt;адрес&gt; &amp; x</pre>" {
		t.Errorf("htmlPre = %q", got)
	}
}

func TestBot_ServerURL(t *testing.T) {
	// public_url wins outright.
	b := &TelegramBot{ServerURL: "https://vps.example.com:8443", ListenAddr: ":9999"}
	if got := b.serverURL(); got != "https://vps.example.com:8443" {
		t.Errorf("serverURL() = %q, want the configured public_url", got)
	}

	// No public_url: port comes from ListenAddr, host is the detected
	// outbound IP (or the placeholder if there's no route).
	b = &TelegramBot{ListenAddr: ":9000"}
	got := b.serverURL()
	if !strings.HasPrefix(got, "https://") || !strings.HasSuffix(got, ":9000") {
		t.Errorf("serverURL() = %q, want https://<host>:9000", got)
	}

	// An explicit listen host is used as-is.
	b = &TelegramBot{ListenAddr: "10.0.0.5:8443"}
	if got := b.serverURL(); got != "https://10.0.0.5:8443" {
		t.Errorf("serverURL() = %q, want https://10.0.0.5:8443", got)
	}
}

func TestTelegramBot_UnknownCommandIsRussian(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/nope")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "неизвестная команда") || !strings.Contains(reply, "/menu") {
		t.Errorf("unknown-command reply = %q", reply)
	}
}

func TestTelegramBot_AddRouterReturnsConfigureLine(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	bot := &TelegramBot{
		Token:        "test-token",
		AllowedChats: map[int64]bool{1: true},
		Store:        store,
		Fingerprint:  "deadbeef",
		ServerURL:    "https://vps.example.com:8443",
		APIBase:      srv.URL,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/add_router home Дом")
	reply := fake.waitForReply(t, 3*time.Second)

	if !store.HasRouter("home") {
		t.Fatal("router not registered after /add_router")
	}
	tok, _ := store.TokenFor("home")
	want := "keenetic-xray agent configure https://vps.example.com:8443 home deadbeef " + tok
	if !strings.Contains(reply, want) {
		t.Errorf("reply = %q\nwant it to contain %q", reply, want)
	}
	if !strings.Contains(reply, "S99keenetic-xray restart") {
		t.Errorf("reply = %q\nwant a restart reminder -- an already-running daemon won't pick up new agent settings without one", reply)
	}
	// The command must be a separately-copyable <pre> block (HTML mode).
	msg := fake.lastSent(t)
	if msg.ParseMode != "HTML" {
		t.Errorf("parse_mode = %q, want HTML", msg.ParseMode)
	}
	if !strings.Contains(msg.Text, "<pre>") || !strings.Contains(msg.Text, "</pre>") {
		t.Errorf("reply not wrapped in <pre>: %q", msg.Text)
	}
}

// TestTelegramBot_AddRouterOmitsFingerprintInDomainMode covers the other
// half of the same live scenario TestTelegramBot_AddRouterReturnsConfigureLine
// checks: with a domain configured (ACME/autocert instead of self-signed
// + pinning), the printed command must have 3 args, not 4 -- a stray
// fingerprint there would make `agent configure` reject it outright
// (see cmd/keenetic-xray/agent.go's 3-or-4-arg agentConfigure).
func TestTelegramBot_AddRouterOmitsFingerprintInDomainMode(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	bot := &TelegramBot{
		Token:        "test-token",
		AllowedChats: map[int64]bool{1: true},
		Store:        store,
		Fingerprint:  "deadbeef", // still generated/available for IP-mode routers
		Domain:       "vps.example.com",
		ServerURL:    "https://vps.example.com:8443",
		APIBase:      srv.URL,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/add_router home Дом")
	reply := fake.waitForReply(t, 3*time.Second)

	tok, _ := store.TokenFor("home")
	want := "keenetic-xray agent configure https://vps.example.com:8443 home " + tok
	if !strings.Contains(reply, want) {
		t.Errorf("reply = %q\nwant it to contain %q", reply, want)
	}
	if strings.Contains(reply, "deadbeef") {
		t.Errorf("reply = %q\nmust not contain the fingerprint in domain mode", reply)
	}
	if !strings.Contains(reply, "S99keenetic-xray restart") {
		t.Errorf("reply = %q\nwant a restart reminder in domain mode too", reply)
	}
}

func TestTelegramBot_AddRouterRejectsBadID(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/add_router bad/id")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "id роутера") {
		t.Errorf("reply = %q, want an invalid-id message", reply)
	}
	if len(store.Routers()) != 0 {
		t.Error("an invalid id must not be registered")
	}
}

func TestTelegramBot_RemoveRouter(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "home")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/remove_router home")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "убран из реестра") {
		t.Errorf("reply = %q", reply)
	}
	if store.HasRouter("home") {
		t.Error("router still registered after /remove_router")
	}
}

func TestTelegramBot_Rename(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "home")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/rename home Дом милый дом")
	if reply := fake.waitForReply(t, 3*time.Second); !strings.Contains(reply, "Дом милый дом") {
		t.Errorf("reply = %q", reply)
	}
	if store.NameFor("home") != "Дом милый дом" {
		t.Errorf("NameFor(home) = %q", store.NameFor("home"))
	}
}

func TestTelegramBot_StatusNoArg_Overview(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "home")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/status")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "home") || !strings.Contains(reply, "⚪") {
		t.Errorf("/status overview = %q, want it to list 'home' with a status dot", reply)
	}
}

func TestTelegramBot_ListRoutersEmpty(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/routers")
	if reply := fake.waitForReply(t, 3*time.Second); !strings.Contains(reply, "/add_router") {
		t.Errorf("empty /routers = %q, want a hint to add one", reply)
	}
}

func TestTelegramBot_ListRoutersWithEntries(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "home")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/routers")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "home") || !strings.Contains(reply, "ещё не подключался") {
		t.Errorf("/routers = %q, want it to list 'home'", reply)
	}
}

func TestTelegramBot_UnknownRouterRejected(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token:        "test-token",
		AllowedChats: map[int64]bool{1: true},
		Store:        store,
		APIBase:      srv.URL,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/status router-99")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "нет такого роутера") {
		t.Errorf("reply = %q, want an unknown-router message", reply)
	}
}

func TestTelegramBot_StatusRoundTrip(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	// Complete the initial heartbeat before the bot can check online status.
	if _, err := store.Dequeue("router-1"); err != nil {
		t.Fatal(err)
	}
	bot := &TelegramBot{
		Token:         "test-token",
		AllowedChats:  map[int64]bool{1: true},
		Store:         store,
		APIBase:       srv.URL,
		ResultTimeout: 3 * time.Second,
	}
	runBotInBackground(t, bot)

	// Simulate the router agent: watch for the command the bot enqueues
	// and post a result back, like the real /agent/poll+/agent/result
	// round trip would (but driven directly against the Store here,
	// since this test is about the bot's behavior, not the HTTP layer
	// already covered by server_test.go).
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cmd, _ := store.Dequeue("router-1"); cmd != nil {
				store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: "variant: full"})
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	fake.push(1, "/status router-1")
	reply := fake.waitForReply(t, 3*time.Second)
	want := "router-1: variant: full"
	if reply != want {
		t.Errorf("reply = %q, want %q", reply, want)
	}
}

func TestTelegramBot_TimesOutWhenRouterNeverAnswers(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	// The router is online (just polled) but won't answer this command;
	// an offline router gets different phrasing (see TestStepResult).
	_, _ = store.Dequeue("router-1")
	bot := &TelegramBot{
		Token:         "test-token",
		AllowedChats:  map[int64]bool{1: true},
		Store:         store,
		APIBase:       srv.URL,
		ResultTimeout: 100 * time.Millisecond,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/restart router-1")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "в очереди") || strings.Contains(reply, "офлайн") {
		t.Errorf("reply = %q, want a not-answered-yet message", reply)
	}
}

func TestTelegramBot_RouterOfflineMessage(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1") // registered, never polled -> offline
	bot := &TelegramBot{
		Token: "test-token", AllowedChats: map[int64]bool{1: true},
		Store: store, APIBase: srv.URL, ResultTimeout: 3 * time.Second,
	}
	runBotInBackground(t, bot)

	start := time.Now()
	fake.push(1, "/status router-1")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "офлайн") {
		t.Errorf("reply = %q, want an offline note", reply)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("offline router should not burn the full ResultTimeout")
	}
}

func TestTelegramBot_SwitchDispatchesCorrectAction(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token:         "test-token",
		AllowedChats:  map[int64]bool{1: true},
		Store:         store,
		APIBase:       srv.URL,
		ResultTimeout: 2 * time.Second,
	}
	runBotInBackground(t, bot)

	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if cmd, _ := store.Dequeue("router-1"); cmd != nil {
				store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: fmt.Sprintf("ran %s", cmd.Action)})
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	fake.push(1, "/switch router-1 backup")
	reply := fake.waitForReply(t, 3*time.Second)
	want := "router-1: ran " + ActionSwitchBackup
	if reply != want {
		t.Errorf("reply = %q, want %q", reply, want)
	}
}

func TestTelegramBot_FailoverDispatchesShowAndSet(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "test-token", AllowedChats: map[int64]bool{1: true},
		Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second,
	}
	runBotInBackground(t, bot)

	answer := func(action, output string) {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if cmd, _ := store.Dequeue("router-1"); cmd != nil {
				if cmd.Action != action {
					t.Errorf("dequeued action = %q, want %q", cmd.Action, action)
				}
				store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: output})
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Error("no command was enqueued")
	}

	go answer(ActionFailoverShow, "failures_required: 3")
	fake.push(1, "/failover router-1 show")
	waitSent(t, fake, 3*time.Second, "failures_required: 3")

	go answer(ActionFailoverSet, "failures_required = 6.")
	fake.push(1, "/failover router-1 set failures_required 6")
	waitSent(t, fake, 3*time.Second, "failures_required = 6")
}

func TestTelegramBot_WatchdogDispatchesShowEnableDisableLog(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "test-token", AllowedChats: map[int64]bool{1: true},
		Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second,
	}
	runBotInBackground(t, bot)

	answer := func(action, output string) {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if cmd, _ := store.Dequeue("router-1"); cmd != nil {
				if cmd.Action != action {
					t.Errorf("dequeued action = %q, want %q", cmd.Action, action)
				}
				store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: output})
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Error("no command was enqueued")
	}

	go answer(ActionWatchdogShow, "вотчдог: true (проверка каждые */2 * * * * через /opt/etc/init.d/S99keenetic-xray)\ncron: работает")
	fake.push(1, "/watchdog router-1 show")
	waitSent(t, fake, 3*time.Second, "вотчдог: true")

	go answer(ActionWatchdogEnable, "вотчдог включён (cron подтверждён работающим)")
	fake.push(1, "/watchdog router-1 enable")
	waitSent(t, fake, 3*time.Second, "вотчдог включён")

	go answer(ActionWatchdogDisable, "вотчдог выключен")
	fake.push(1, "/watchdog router-1 disable")
	waitSent(t, fake, 3*time.Second, "вотчдог выключен")

	go answer(ActionWatchdogLog, "перезапусков не зафиксировано")
	fake.push(1, "/watchdog router-1 log")
	waitSent(t, fake, 3*time.Second, "перезапусков не зафиксировано")
}

func TestTelegramBot_WatchdogRejectsBadUsage(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "test-token", AllowedChats: map[int64]bool{1: true},
		Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/watchdog router-1 bogus")
	waitSent(t, fake, 3*time.Second, "формат: /watchdog")

	if cmd, _ := store.Dequeue("router-1"); cmd != nil {
		t.Errorf("expected no command enqueued for a bad watchdog action, got %+v", cmd)
	}
}

func TestTelegramBot_PortsRejectsBadUsage(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "test-token", AllowedChats: map[int64]bool{1: true},
		Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/ports router-1 1090")
	waitSent(t, fake, 3*time.Second, "формат: /ports")

	if cmd, _ := store.Dequeue("router-1"); cmd != nil {
		t.Errorf("expected no command enqueued for a bad /ports usage, got %+v", cmd)
	}
}

func TestTelegramBot_FailoverSetRejectsWithoutEnqueue(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{Token: "test-token", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	runBotInBackground(t, bot)

	fake.push(1, "/failover router-1 set failures_required")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "формат:") {
		t.Errorf("reply = %q, want a usage message", reply)
	}
	if n := store.PendingCount("router-1"); n != 0 {
		t.Errorf("PendingCount = %d, want 0 (malformed set must not enqueue)", n)
	}
}

func TestTelegramBot_SwitchInvalidRoleRejectedWithoutEnqueue(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token:        "test-token",
		AllowedChats: map[int64]bool{1: true},
		Store:        store,
		APIBase:      srv.URL,
	}
	runBotInBackground(t, bot)

	fake.push(1, "/switch router-1 sideways")
	reply := fake.waitForReply(t, 3*time.Second)
	if !strings.Contains(reply, "формат") {
		t.Errorf("reply = %q, want a usage message", reply)
	}
	if n := store.PendingCount("router-1"); n != 0 {
		t.Errorf("pending commands = %d, want 0 (invalid role must not enqueue)", n)
	}
}
