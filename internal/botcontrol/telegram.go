package botcontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
)

// telegramAPIBase is the default Bot API base URL; overridable per-bot
// (TelegramBot.APIBase) so tests can point at a local fake server instead
// of needing a real Telegram token and network access.
const telegramAPIBase = "https://api.telegram.org"

// DefaultResultTimeout is how long the bot waits for a router to answer
// a queued command before telling the chat to check back later, rather
// than blocking indefinitely on a router that's offline.
const DefaultResultTimeout = 20 * time.Second

// TelegramBot long-polls Telegram's getUpdates endpoint, authorizes
// senders against an allowlist of chat IDs, parses simple commands, and
// drives them through a Store -- enqueueing on behalf of a named router
// and (best-effort, within ResultTimeout) waiting for that router to
// answer before replying, so an online router feels synchronous even
// though the wire protocol underneath is poll-based.
type TelegramBot struct {
	MCPOwnerID    int64
	mcpMu         sync.Mutex
	Token         string
	AllowedChats  map[int64]bool
	Store         *Store        // router registry + command queues
	Fingerprint   string        // control-server cert SHA-256, echoed in `agent configure` hints
	Domain        string        // "" -> fingerprint-pinned self-signed mode; set -> agentConfigureLines omits the fingerprint (CA trust via ACME, see the control server's autocert support)
	ServerURL     string        // public URL routers dial, e.g. https://vps.example.com:8443; "" -> derived from ListenAddr + the detected outbound IP
	ListenAddr    string        // the server's own listen address, used to derive a URL when ServerURL is unset
	APIBase       string        // "" -> telegramAPIBase
	ResultTimeout time.Duration // 0 -> DefaultResultTimeout
	DiagTimeout   time.Duration // 0 -> DefaultDiagTimeout
	Logger        *log.Logger   // nil -> log.Default()
	StopGrace     time.Duration // 0 -> DefaultStopGrace

	// SelfUpdatePath, if set, is the trigger file the "Обновить сервер"
	// button touches -- a systemd .path unit watches it and runs the
	// root self-update. Empty -> the button isn't configured.
	SelfUpdatePath string
	updateWait     time.Duration // see serverUpdateWait; tests shorten it

	// CurrentVersion is this server's own version: the one that "update the
	// agents on all routers" is about (see telegram_fleet.go).
	CurrentVersion string

	// UpdateChecker looks up this project's own latest GitHub releases
	// (the app itself, and mirrored xray-core tags) live, instead of
	// trusting whatever was compiled into this control-server build.
	// Nil -> every live-lookup site falls back to its compiled default
	// (xraycore.PrereleaseTag for the core screen; AppUpdateWatcher
	// simply isn't started).
	UpdateChecker *updatecheck.Checker

	// Settings makes and takes the file that moves the server to another machine.
	// Nil -> the bot has none to offer.
	Settings   SettingsCopy
	copyMu     sync.Mutex
	copyOffers map[int64]*copyOffer // per chat: the file that waits for a yes
	rival      rival

	client     *http.Client
	clientOnce sync.Once
	wizardMu   sync.Mutex
	wizards    map[int64]*wizState // per-chat multi-step dialog state (e.g. /add_router)

	notices notices
	answers answering       // what is answering a chat right now, see finish
	work    context.Context // what answers a chat works on, see answerContext; nil before Run
	laneMu  sync.Mutex
	lanes   map[int64][]waitingMessage // per chat: messages that wait for the one before, see inTurn
	screens screenSeq                  // which tap each message is on, so a late answer cannot redraw a screen the operator has left

	routeMenuMu sync.Mutex
	routeMenus  map[int64]routeMenu // per-chat 📍 Маршруты state: the list snapshot the buttons index into

	presetMenuMu sync.Mutex
	presetMenus  map[int64]presetMenu // per-chat 📦 Готовые списки state: the preset snapshot the buttons index into

	adaptiveMenuMu sync.Mutex
	adaptiveMenus  map[int64]adaptiveMenu // per-chat 🎯 list / exclusions state: the snapshots the adx* buttons index into

	flapMu sync.Mutex
	flap   map[string]*flapWindow // per-router failover-notification rate state

	selfUpdateMu   sync.Mutex
	selfUpdateMsgs map[string]pendingMsg // per-router: where "self_update" was last shown, so the later confirmation event can edit it in place

	fleetMu   sync.Mutex
	fleet     *fleetUpdate  // the "update the agents on all routers" under way, nil if there is none
	fleetPoll time.Duration // 0 -> defaultFleetPoll

	dnsTopMu sync.Mutex
	dnsTop   map[string][]dnsTestTopRow // per-router: the last 🧭 DNS test ranking, for "✅ Применить весь топ" (too long for callback_data)

	// ScanTimeout is how long the 🔎 flow waits for a routes_scan answer.
	// 0 -> DefaultScanTimeout.
	ScanTimeout time.Duration
	scanMu      sync.Mutex
	scans       map[string]*scanSession // by the short token a rs* button carries
}

// pendingMsg is one chat message a later event should edit in place
// rather than post a separate new message about.
type pendingMsg struct {
	chatID int64
	msgID  int
	at     time.Time
	tap    uint64 // which one the message was on: see screenSeq
}

// routeMenu is what the bot last showed on the 📍 Маршруты screen for one
// chat: the router it's for and the ordered list snapshot from
// routes_names, so a button carrying just an index resolves to a name.
type routeMenu struct {
	routerID string
	items    []routeItem
}

type routeItem struct {
	name     string
	count    int
	disabled bool
	iface    string
}

// Flap-mute thresholds: if a router produces flapThreshold "failover"
// events within flapWindowDur, further failover *and* recovery
// notifications are held for flapMuteDur. Only "daemon_start" (a fresh
// process) clears the mute early -- a "recovered" event does not, since
// recover-then-fail-again is exactly the pattern being muted.
const (
	flapWindowDur = 15 * time.Minute
	flapThreshold = 4
	flapMuteDur   = 30 * time.Minute
)

type flapWindow struct {
	events     []time.Time
	mutedUntil time.Time
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
}

type tgMessage struct {
	From      tgSender    `json:"from"`
	MessageID int         `json:"message_id"`
	Chat      tgChat      `json:"chat"`
	Text      string      `json:"text"`
	Document  *tgDocument `json:"document"`
}

// tgDocument is a Telegram file attachment. FileID resolves to actual
// bytes via getFile -> file_path -> a GET on a *different* base path
// (see downloadFile) -- Telegram never puts file content in the update
// itself.
type tgDocument struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name"`
}

type tgChat struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
}

type tgSender struct {
	ID int64 `json:"id"`
}

type tgCallbackQuery struct {
	From    tgSender   `json:"from"`
	ID      string     `json:"id"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgGetUpdatesResponse struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

// inlineKeyboard is Telegram's inline_keyboard reply markup: rows of
// buttons, each carrying opaque callback_data the bot routes on.
type inlineKeyboard struct {
	InlineKeyboard [][]inlineButton `json:"inline_keyboard"`
}

type inlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

// Run long-polls Telegram for updates and handles each until ctx is
// cancelled, at which point it returns ctx.Err() -- once what was answering a
// chat is through, or StopGrace has passed (see finish).
func (b *TelegramBot) Run(ctx context.Context) error {
	b.initClient()
	b.wizards = make(map[int64]*wizState)
	b.routeMenus = make(map[int64]routeMenu)
	b.presetMenus = make(map[int64]presetMenu)
	if err := b.setMyCommands(ctx); err != nil && ctx.Err() == nil {
		b.logger().Printf("telegram: %s", b.scrubToken(err))
	}

	var offset int64
	defer func() { b.confirm(offset) }()
	work, stopWork := b.answerContext(ctx)
	b.work = work
	defer b.finish(stopWork)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		updates, err := b.getUpdates(ctx, offset, 50*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			b.logger().Printf("telegram: getUpdates: %s", b.scrubToken(err))
			b.watchForRival(err, time.Now())
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
			continue
		}

		for _, u := range updates {
			if ctx.Err() != nil {
				return ctx.Err() // this one and the rest are for the next process
			}
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			b.handleUpdate(work, u)
		}
	}
}

// confirm tells Telegram that the updates before offset are done with. It would send
// them again, and the next process would do once more what this one has done last: a
// restore from a copy restarts the server right after the tap that has asked for it.
func (b *TelegramBot) confirm(offset int64) {
	if offset == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := b.getUpdates(ctx, offset, 0); err != nil {
		b.logger().Printf("telegram: getUpdates: %s", b.scrubToken(err))
	}
}

func (b *TelegramBot) handleUpdate(ctx context.Context, u tgUpdate) {
	switch {
	case u.CallbackQuery != nil:
		if m := u.CallbackQuery.Message; m != nil {
			defer b.survive(m.Chat.ID)
		}
		b.handleCallback(ctx, *u.CallbackQuery)
	case u.Message != nil:
		if b.AllowedChats[u.Message.Chat.ID] { // do not reveal to others that this bot exists
			b.inTurn(ctx, *u.Message)
		}
	}
}

// inBackground runs fn on a goroutine of its own, for a chat that waits for what
// comes of it.
func (b *TelegramBot) inBackground(chatID int64, fn func()) {
	b.answers.begin()
	go func() {
		defer b.answers.end()
		defer b.survive(chatID)
		fn()
	}()
}

// survive, deferred, keeps a panic in the answer to one chat from taking the whole
// server down, and with it the link to every router. In the update loop that would
// be over and over: Telegram sends an update again until the next one is asked for.
func (b *TelegramBot) survive(chatID int64) {
	p := recover()
	if p == nil {
		return
	}
	b.logger().Printf("telegram: panic: %v\n%s", p, debug.Stack())
	if !b.AllowedChats[chatID] {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b.sendMessage(ctx, chatID, fmt.Sprintf("⚠️ Внутренняя ошибка бота: %v\n\nСервер работает дальше, а эта команда могла не выполниться. "+
		"Подробности на сервере: journalctl -u keenetic-xray-control-server", p))
}

func (b *TelegramBot) logger() *log.Logger {
	if b.Logger != nil {
		return b.Logger
	}
	return log.Default()
}

// initClient sets b.client once. Both Run and NotifyEvent (which can be
// called from a server request goroutine before Run has started) go
// through here so the two never race on the field.
func (b *TelegramBot) initClient() {
	b.clientOnce.Do(func() {
		if b.client == nil {
			b.client = &http.Client{Timeout: 65 * time.Second} // > the 50s long-poll timeout
		}
	})
}

// httpClient is for whoever calls Telegram: a background answer may be the first.
func (b *TelegramBot) httpClient() *http.Client {
	b.initClient()
	return b.client
}

// notify DMs every allowed chat one line about routerID, prefixed with
// the router's name.
func (b *TelegramBot) notify(routerID, body string) {
	b.NotifyServer("🔔 " + b.routerLabel(routerID) + "\n" + body)
}

// NotifyServer DMs every allowed chat with body, unprefixed -- for
// announcements about the control-server itself (e.g. a completed
// self-update) rather than about any one router.
func (b *TelegramBot) NotifyServer(body string) {
	b.announce(body, inlineKeyboard{}, b.everyChat()...)
}

// NotifyEvent DMs every allowed chat about an unsolicited router event
// (a failover switch, the daemon starting). Called from the control
// server's /agent/event handler. Once a router is judged to be flapping,
// both failover and recovery notifications are held for flapMuteDur so
// the chat isn't buried; "daemon_start" clears that mute, unless the program
// itself is being started over and over, which is muted likewise.
func (b *TelegramBot) NotifyEvent(routerID string, ev Event) {
	switch ev.Kind {
	case "daemon_start":
		if b.fleetUpdating(routerID) {
			b.clearFlap(routerID)
			return // one of these per router would push the table out of sight
		}
		drop, notice := b.flapCheck(routerID+" daemon_start", "⚠️ программа на роутере запускается снова и снова: %d раз за %s. "+
			"Если это не ты её перезапускаешь, посмотри 🩺 Doctor и лог. Уведомления о запусках приглушены на %s.")
		switch {
		case drop:
		case notice != "":
			b.notify(routerID, notice)
		default:
			b.clearFlap(routerID)
			b.notify(routerID, ev.Text)
		}
	case "recovered":
		if b.flapMuted(routerID) {
			return // still in a flap storm -- the operator's been told
		}
		b.notify(routerID, ev.Text)
	case "failover":
		drop, notice := b.flapCheck(routerID, "⚠️ primary флапает: %d переключений за %s. Уведомления о failover приглушены на %s.")
		switch {
		case drop:
			return
		case notice != "":
			b.notify(routerID, notice)
		default:
			b.notify(routerID, ev.Text)
		}
	case "self_update":
		b.notifySelfUpdate(routerID, ev.Text)
	default:
		b.notify(routerID, ev.Text)
	}
}

// selfUpdateMsgMaxAge bounds how long a "self_update" click is
// remembered for editing. Generous over watchPostUpdate's own 2-minute
// postUpdateWindow: fetch+opkg-install+daemon-restart+reconnect+the next
// heartbeat all have to happen first, on a possibly slow uplink, before
// the confirmation event this is waiting for can even be sent.
const selfUpdateMsgMaxAge = 20 * time.Minute

// rememberSelfUpdateMsg records where a self_update click's own
// "обновление агента запущено…" result was shown, so notifySelfUpdate
// can edit that same message in place once the real outcome arrives --
// from a completely separate request, well after this one returned
// (logSelfUpdateOutcome on a pre-restart failure, or watchPostUpdate /
// watchAutoRollbackNotice on the *next* process's own startup).
//
// Found live (2026-09-16): without this, the operator has no way to
// tell a genuinely still-running update apart from one that already
// finished -- the click's own reply is, by design, never edited again
// on its own, and the actual confirmation lands as a separate message
// that's easy not to notice or not connect to the click at all. Two
// live tests were both read as "the button hung" when the update had
// in fact already completed successfully.
func (b *TelegramBot) rememberSelfUpdateMsg(routerID string, chatID int64, msgID int) {
	b.selfUpdateMu.Lock()
	defer b.selfUpdateMu.Unlock()
	if b.selfUpdateMsgs == nil {
		b.selfUpdateMsgs = map[string]pendingMsg{}
	}
	b.selfUpdateMsgs[routerID] = pendingMsg{chatID: chatID, msgID: msgID, at: time.Now(), tap: b.screens.current(chatID, msgID)}
}

// notifySelfUpdate edits routerID's remembered self-update message with
// the real outcome when one is on record and still fresh enough to
// plausibly be the update this event reports on, falling back to an
// ordinary broadcast otherwise (no click on record at all -- triggered
// over SSH/CLI instead -- a stale entry, or the edit itself failing,
// e.g. because Telegram will no longer touch a message old enough, or the
// operator having taken the message to another screen). An
// update of all routers at once has a message of its own to put it in.
func (b *TelegramBot) notifySelfUpdate(routerID, text string) {
	inTable := b.fleetReport(routerID, text)
	b.selfUpdateMu.Lock()
	m, ok := b.selfUpdateMsgs[routerID]
	if ok {
		delete(b.selfUpdateMsgs, routerID)
	}
	b.selfUpdateMu.Unlock()

	tell := func() {
		if !inTable {
			b.notify(routerID, text)
		}
	}
	if !ok || time.Since(m.at) > selfUpdateMsgMaxAge || b.screens.current(m.chatID, m.msgID) != m.tap {
		tell()
		return
	}
	b.initClient()
	b.inBackground(m.chatID, func() { // the router waits for its event to be taken
		if !b.editMessageText(context.Background(), m.chatID, m.msgID, b.routerCardText(routerID)+"\n\n"+text, routerCardKB(routerID)) {
			tell()
		}
	})
}

// flapMuted reports whether routerID's failover notifications are
// currently held.
func (b *TelegramBot) flapMuted(routerID string) bool {
	b.flapMu.Lock()
	defer b.flapMu.Unlock()
	w := b.flap[routerID]
	return w != nil && time.Now().Before(w.mutedUntil)
}

// flapCheck records an event under key, a router's failovers under its ID, and decides what to do
// with it: drop it (already muted), replace it with a one-time mute
// notice (threshold just crossed: format, for the number, the time and how long
// it is muted), or let it through (notice == "").
func (b *TelegramBot) flapCheck(key, format string) (drop bool, notice string) {
	now := time.Now()
	b.flapMu.Lock()
	defer b.flapMu.Unlock()
	if b.flap == nil {
		b.flap = map[string]*flapWindow{}
	}
	w := b.flap[key]
	if w == nil {
		w = &flapWindow{}
		b.flap[key] = w
	}
	if now.Before(w.mutedUntil) {
		return true, ""
	}

	cutoff := now.Add(-flapWindowDur)
	kept := w.events[:0]
	for _, t := range w.events {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	w.events = append(kept, now)

	if len(w.events) >= flapThreshold {
		n := len(w.events)
		w.mutedUntil = now.Add(flapMuteDur)
		w.events = nil
		return false, fmt.Sprintf(format, n, shortDur(flapWindowDur), shortDur(flapMuteDur))
	}
	return false, ""
}

func (b *TelegramBot) clearFlap(routerID string) {
	b.flapMu.Lock()
	if b.flap != nil {
		delete(b.flap, routerID)
	}
	b.flapMu.Unlock()
}

// NotifyOffline DMs every allowed chat when a router stops polling, and
// again when it resumes. Called by OfflineWatcher.
func (b *TelegramBot) NotifyOffline(routerID string, online bool) {
	if online {
		b.notify(routerID, "🟢 снова на связи")
		return
	}
	b.notify(routerID, "🔴 не выходит на связь")
}

// NotifyAppUpdate DMs every allowed chat when a newer keenetic-xray
// release is found than what's currently running -- either this control
// server itself (subject == "") or a specific router's last-reported
// agent version (subject == routerID). Called by AppUpdateWatcher, at
// most once per newly-seen target version per subject.
func (b *TelegramBot) NotifyAppUpdate(subject, from, to string) {
	if subject == "" {
		b.NotifyServer(fmt.Sprintf("⬆️ доступно обновление control-server: %s → %s\nОбновить: «⬆️ Обновить сервер» в главном меню.", from, to))
		return
	}
	b.notify(subject, fmt.Sprintf("⬆️ доступно обновление агента: %s → %s\nОбновить: «🔁 Обновить агент» в карточке роутера.", from, to))
}

// scrubToken renders err for logging with the bot token redacted.
// Transport failures from b.client are *url.Error values whose message
// embeds the request URL, and the Telegram API carries the token in the
// URL path (/bot<token>/...), so logging such an error verbatim would
// write the token to stderr/syslog.
func (b *TelegramBot) scrubToken(err error) string {
	msg := err.Error()
	if b.Token != "" {
		msg = strings.ReplaceAll(msg, b.Token, "<redacted>")
	}
	return msg
}

func (b *TelegramBot) apiBase() string {
	if b.APIBase != "" {
		return b.APIBase
	}
	return telegramAPIBase
}

func (b *TelegramBot) resultTimeout() time.Duration {
	if b.ResultTimeout > 0 {
		return b.ResultTimeout
	}
	return DefaultResultTimeout
}

// getUpdates fetches the updates from offset on, and waits for one if there are none.
func (b *TelegramBot) getUpdates(ctx context.Context, offset int64, wait time.Duration) ([]tgUpdate, error) {
	url := fmt.Sprintf("%s/bot%s/getUpdates?timeout=%d&offset=%d", b.apiBase(), b.Token, int(wait.Seconds()), offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, newAPIError("getUpdates", resp, data)
	}
	var out tgGetUpdatesResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decoding getUpdates response: %w", err)
	}
	if !out.OK {
		return nil, fmt.Errorf("getUpdates: response ok=false")
	}
	return out.Result, nil
}

// apiTimeout is how long one Bot API call may take: the update loop makes some.
const apiTimeout = 15 * time.Second

// apiError is an answer of the Bot API that is not a success.
type apiError struct {
	method, status string
	code           int
	description    string        // Telegram's own words, if it gave any
	retryAfter     time.Duration // the pause it asks for with a 429
}

func (e *apiError) Error() string {
	return strings.TrimSuffix(fmt.Sprintf("%s: %s: %s", e.method, e.status, e.description), ": ")
}

func newAPIError(method string, resp *http.Response, body []byte) *apiError {
	var answer struct {
		Description string `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	_ = json.Unmarshal(body, &answer)
	return &apiError{method: method, status: resp.Status, code: resp.StatusCode, description: answer.Description,
		retryAfter: time.Duration(answer.Parameters.RetryAfter) * time.Second}
}

// apiPost calls one Bot API method with a JSON payload and returns the
// raw response body. A non-2xx status is an error (*apiError); the caller
// decides whether that is worth logging. A short pause that Telegram asks for
// is kept, and the call repeated.
func (b *TelegramBot) apiPost(ctx context.Context, method string, payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	for try := 1; ; try++ {
		data, err := b.apiPostOnce(ctx, method, body)
		var answer *apiError
		if !errors.As(err, &answer) || try == 3 || answer.retryAfter <= 0 || answer.retryAfter > 5*time.Second {
			return data, err
		}
		select {
		case <-ctx.Done():
			return data, err
		case <-time.After(answer.retryAfter):
		}
	}
}

func (b *TelegramBot) apiPostOnce(ctx context.Context, method string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	url := fmt.Sprintf("%s/bot%s/%s", b.apiBase(), b.Token, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return data, newAPIError(method, resp, data)
	}
	return data, nil
}

// sendDocument uploads body as a file called name, with an optional
// caption and keyboard -- for output too long for a message, which send
// would cut at telegramTextLimit.
func (b *TelegramBot) sendDocument(ctx context.Context, chatID int64, name string, body []byte, caption string, kb inlineKeyboard) error {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	if caption != "" {
		if r := []rune(caption); len(r) > 1000 { // Telegram's caption limit is 1024
			caption = string(r[:1000]) + "…"
		}
		_ = mw.WriteField("caption", caption)
	}
	if len(kb.InlineKeyboard) > 0 {
		markup, _ := json.Marshal(kb)
		_ = mw.WriteField("reply_markup", string(markup))
	}
	fw, err := mw.CreateFormFile("document", name)
	if err != nil {
		return err
	}
	if _, err := fw.Write(body); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	url := fmt.Sprintf("%s/bot%s/sendDocument", b.apiBase(), b.Token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := b.httpClient().Do(req)
	if err != nil {
		return errors.New(b.scrubToken(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("sendDocument: %s: %s", resp.Status, bytes.TrimSpace(data))
	}
	return nil
}

// deleteMessage removes one message, best-effort, and reports whether it
// did. In a private chat a bot may delete the user's own messages; in a
// group it needs the admin right to.
func (b *TelegramBot) deleteMessage(ctx context.Context, chatID int64, messageID int) bool {
	if messageID == 0 {
		return false
	}
	if _, err := b.apiPost(ctx, "deleteMessage", map[string]any{"chat_id": chatID, "message_id": messageID}); err != nil {
		b.logger().Printf("telegram: %s", b.scrubToken(err))
		return false
	}
	return true
}

// downloadFile fetches one Telegram-hosted file's bytes given its
// file_id. Bot API quirk: getFile only resolves file_id -> file_path;
// the actual bytes live under a *different* base path than every other
// method (.../file/bot<token>/<file_path>, not .../bot<token>/<method>
// the way apiPost calls work), so this can't just reuse apiPost. Capped
// at 1MB, same limit apiPost itself applies to response bodies -- a
// WireGuard/AmneziaWG .conf is a few hundred bytes.
func (b *TelegramBot) downloadFile(ctx context.Context, fileID string) ([]byte, error) {
	data, err := b.apiPost(ctx, "getFile", map[string]any{"file_id": fileID})
	if err != nil {
		return nil, err
	}
	var out struct {
		Result struct {
			FilePath string `json:"file_path"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decoding getFile response: %w", err)
	}
	if out.Result.FilePath == "" {
		return nil, fmt.Errorf("getFile: empty file_path")
	}

	url := fmt.Sprintf("%s/file/bot%s/%s", b.apiBase(), b.Token, out.Result.FilePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading file: unexpected status %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// sendMessage sends plain text with no keyboard, best-effort.
func (b *TelegramBot) sendMessage(ctx context.Context, chatID int64, text string) {
	b.sendMessageKB(ctx, chatID, text, inlineKeyboard{})
}

// sendMessageKB sends plain text with an optional inline keyboard and
// returns the new message's ID (0 if the send failed).
func (b *TelegramBot) sendMessageKB(ctx context.Context, chatID int64, text string, kb inlineKeyboard) int {
	return b.send(ctx, chatID, text, kb, "")
}

// sendMessageHTML sends text parsed as Telegram HTML -- used for <pre>
// blocks so the client shows a per-block copy button.
func (b *TelegramBot) sendMessageHTML(ctx context.Context, chatID int64, text string, kb inlineKeyboard) int {
	return b.send(ctx, chatID, text, kb, "HTML")
}

// telegramTextLimit is Telegram's per-message text limit (4096 UTF-16 code
// units per the Bot API docs; an emoji is mostly two), less a margin.
const telegramTextLimit = 4000

// truncateForTelegram cuts text down to telegramTextLimit if it's
// over, appending a marker so the operator knows content was cut rather
// than silently losing the tail (BOT-05: send/editMessageText used to
// post text at whatever length a caller handed them -- Telegram rejects
// an over-limit message outright, and that failure was visible only in
// the server's own log, never in the chat. daemonLog in particular could
// return up to 500 log lines with no byte/char bound at all, easily
// exceeding this).
func truncateForTelegram(text string) string {
	const marker = "\n… (обрезано, сообщение слишком длинное)"
	limit := telegramTextLimit - utf8.RuneCountInString(marker)
	units, cut := 0, 0
	for i, r := range text {
		if units <= limit {
			cut = i
		}
		units += max(1, utf16.RuneLen(r))
	}
	if units <= telegramTextLimit {
		return text
	}
	return text[:cut] + marker
}

func (b *TelegramBot) send(
	ctx context.Context, chatID int64, text string, kb inlineKeyboard, parseMode string) int {
	id, err := b.trySend(ctx, chatID, text, kb, parseMode)
	if err != nil {
		b.logger().Printf("telegram: %s", b.scrubToken(err))
	}
	return id
}

func (b *TelegramBot) trySend(ctx context.Context, chatID int64, text string, kb inlineKeyboard, parseMode string) (int, error) {
	text = truncateForTelegram(text)
	payload := map[string]any{"chat_id": chatID, "text": text}
	if len(kb.InlineKeyboard) > 0 {
		payload["reply_markup"] = kb
	}
	if parseMode != "" {
		payload["parse_mode"] = parseMode
	}
	data, err := b.apiPost(ctx, "sendMessage", payload)
	if err != nil {
		return 0, err
	}
	var out struct {
		Result struct {
			MessageID int `json:"message_id"`
		} `json:"result"`
	}
	_ = json.Unmarshal(data, &out)
	return out.Result.MessageID, nil
}

// htmlPre wraps s in a Telegram <pre> block (monospace, own copy button),
// escaping the three characters that matter for HTML parse mode.
func htmlPre(s string) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
	return "<pre>" + esc + "</pre>"
}

// editMessageText replaces an existing message's text and keyboard in
// place. Returns false if the edit failed (e.g. the message is too old);
// "message is not modified" counts as success, and so does an edit that would
// replace a screen the operator has gone to since: see left.
func (b *TelegramBot) editMessageText(ctx context.Context, chatID int64, messageID int, text string, kb inlineKeyboard) bool {
	if b.left(ctx, chatID, messageID) {
		return true
	}
	ok, _ := b.tryEditMessageText(ctx, chatID, messageID, text, kb)
	return ok
}

// tryEditMessageText is editMessageText that also tells a message that cannot be
// edited (refused: deleted, for one) from a failure that may pass (a timeout, a
// rate limit).
func (b *TelegramBot) tryEditMessageText(ctx context.Context, chatID int64, messageID int, text string, kb inlineKeyboard) (ok, refused bool) {
	if messageID == 0 {
		return false, true
	}
	text = truncateForTelegram(text)
	payload := map[string]any{"chat_id": chatID, "message_id": messageID, "text": text}
	if len(kb.InlineKeyboard) > 0 {
		payload["reply_markup"] = kb
	}
	_, err := b.apiPost(ctx, "editMessageText", payload)
	if err == nil {
		return true, false
	}
	var answer *apiError
	if errors.As(err, &answer) && strings.Contains(answer.description, "message is not modified") {
		return true, false
	}
	b.logger().Printf("telegram: %s", b.scrubToken(err))
	return false, answer != nil && answer.code == http.StatusBadRequest
}

// answerCallback acknowledges a callback query so Telegram stops showing
// the button's loading spinner. Best-effort.
func (b *TelegramBot) answerCallback(ctx context.Context, callbackID, text string) {
	if callbackID == "" {
		return
	}
	payload := map[string]any{"callback_query_id": callbackID}
	if text != "" {
		payload["text"] = text
	}
	if _, err := b.apiPost(ctx, "answerCallbackQuery", payload); err != nil {
		b.logger().Printf("telegram: %s", b.scrubToken(err))
	}
}

// setMyCommands registers the slash commands Telegram shows in its menu.
func (b *TelegramBot) setMyCommands(ctx context.Context) error {
	payload := map[string]any{"commands": []map[string]string{
		{"command": "menu", "description": "меню управления"},
		{"command": "routers", "description": "список роутеров"},
		{"command": "add_router", "description": "добавить роутер"},
		{"command": "help", "description": "справка"},
	}}
	_, err := b.apiPost(ctx, "setMyCommands", payload)
	return err
}

// handleMessage takes a message, which answers dialog st if that is not nil and has
// not ended meanwhile.
func (b *TelegramBot) handleMessage(ctx context.Context, msg tgMessage, st *wizState) {
	if !b.AllowedChats[msg.Chat.ID] {
		return // silently ignore -- do not reveal that this bot exists to unlisted chats
	}
	if fields := strings.Fields(msg.Text); len(fields) > 0 && normalizeCommand(fields[0]) == "/mcp" {
		if b.mcpOwner(msg.Chat, msg.From) {
			b.mcpCommand(ctx, msg.Chat.ID, fields[1:])
		}
		return
	}
	if !b.wizardOpen(st) {
		st = nil
	}
	if msg.Document != nil {
		if !b.handleWizardDocument(ctx, msg.Chat.ID, st, msg.Document) {
			b.takeFile(ctx, msg.Chat.ID, msg.Document)
		}
		return
	}
	text := strings.TrimSpace(msg.Text)
	if st != nil && st.step == wizRCIToken && !isCommandLine(text) {
		// A router admin token: out of the chat history before anything
		// else happens to it.
		st.secretDeleted = b.deleteMessage(ctx, msg.Chat.ID, msg.MessageID)
	}
	if b.handleWizardText(ctx, msg.Chat.ID, st, text) {
		return
	}
	if fields := strings.Fields(text); len(fields) > 0 {
		switch normalizeCommand(fields[0]) {
		case "/start", "/menu":
			b.sendMainMenu(ctx, msg.Chat.ID)
			return
		case "/add_router":
			b.cmdAddRouter(ctx, msg.Chat.ID, fields[1:])
			return
		case "/backup":
			text, kb := b.copyScreen(msg.Chat.ID)
			b.sendMessageKB(ctx, msg.Chat.ID, text, kb)
			return
		case "/diag":
			// A file, not a reply: see sendDiagFile.
			if len(fields) < 2 {
				b.sendMessage(ctx, msg.Chat.ID, "формат: /diag <роутер>")
				return
			}
			b.inBackground(msg.Chat.ID, func() { b.sendDiagFile(ctx, msg.Chat.ID, fields[1]) })
			return
		}
	}
	if reply := b.dispatch(ctx, text); reply != "" {
		b.sendMessage(ctx, msg.Chat.ID, reply)
	}
}

const helpText = `/menu — меню с кнопками (проще всего)
/routers — список роутеров
/add_router <id> [имя] — зарегистрировать роутер, получить строку agent configure
/remove_router <id> — убрать роутер из реестра
/rename <id> <имя> — переименовать роутер
/status — обзор всех роутеров (онлайн/оффлайн, очередь)
/backup — копия настроек сервера файлом: с ней бота можно перенести на другой сервер

Дальше первым аргументом идёт id роутера:
/status <router>
/doctor <router>
/diag <router> — диагностика файлом: конфиг без секретов, память, Proxy0, DNS-маршруты, наши правила iptables, хвост лога
/why <router> <имя сайта|IPv4> — идёт ли он через туннель и почему: списки роутера и конфига, адаптивный набор, исключения, российские диапазоны
/switch <router> primary|backup
/profile_list <router>
/sub_seturl <router> <url>
/sub_refresh <router>
/sub_auto <router> [off|on|<часы>] — автообновление подписки (по умолчанию каждые 12 ч)
/sub_list <router>
/sub_setprimary <router> <index>
/sub_setbackup <router> <index>
/set_primary_source <router> <vless://…|url> [селектор]
/set_backup_source <router> <vless://…|url> [селектор]
/proxy0 <router> [show|on|off]
/proxy0 <router> protocol socks5|http — какой вход отдаёт Proxy-интерфейс
/proxy0 <router> interface Proxy0|Proxy1|… — какой Proxy-интерфейс Keenetic вести
/proxy0 <router> mss auto|off|1200..1452 — клампинг MSS на пути Proxy0 (лечит залипание видео)
/proxy0 <router> wg on|off|show — WG-транспорт: интерфейс WireGuard на роутере в локальный xray
/proxy0 <router> tun on|off|show — TUN-транспорт (экспериментальный): интерфейс OpkgTun на роутере, к которому xray подключается tun-инбаундом
/restart <router> — перезапустить демон
/ensure_core <router> — доустановить ядро xray, если его нет
/update_core <router> [vX.Y.Z|stable] [full|lite|superlite|auto] — обновить/переключить ядро xray (перезапустит xray); lite — облегчённая сборка для роутеров, где мало памяти, superlite — ещё меньше, но только VLESS TCP/XHTTP и Naive
/update <router> — обновить агент (переустановить .ipk)
/failover <router> show — текущие пороги health-check
/failover <router> set <ключ> <значение> — подстроить их (перезапустит демон)
/watchdog <router> show|enable|disable|log — cron, что перезапускает демон, если он упал
/logs <router> [N] — последние N строк лога демона (по умолч. 200)
/ports <router> <socks-port> <http-port> — сменить локальные порты (применяется на лету)
/routes <router> list|show|new <имя> <домены…>|add|del|rm|on|off|iface <имя> <ProxyN|WireguardN|OpkgTunN> — списки доменов в туннель (KeeneticOS 5.0+)
/routes <router> preset add <имя> [ip]|sync [<имя>|all] — готовые списки по сервисам (или кнопка 📦 Готовые списки)
/dns <router> show|test|preset <id> [dot|doh|both]|off — защищённый DNS (DoT/DoH) для роутерного dns-proxy (или кнопка 🧭 DNS)`

func (b *TelegramBot) dispatch(ctx context.Context, text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	cmd, args := normalizeCommand(fields[0]), fields[1:]

	switch cmd {
	case "/help":
		return helpText
	case "/routers":
		return b.listRouters()
	case "/remove_router":
		return b.dispatchRemoveRouter(args)
	case "/rename":
		return b.dispatchRename(args)
	case "/status":
		if len(args) == 0 {
			return b.listRouters() // no router named -> overview of all
		}
		return b.runRouterCommand(ctx, args, ActionStatus, nil)
	case "/doctor":
		return b.runRouterCommand(ctx, args, ActionDoctor, nil)
	case "/why":
		if len(args) != 2 {
			return "формат: /why <роутер> <имя сайта или IPv4> — идёт ли он через туннель и почему"
		}
		return b.runRouterCommand(ctx, args[:1], ActionExplain, args[1:])
	case "/switch":
		return b.dispatchSwitch(ctx, args)
	case "/profile_list":
		return b.runRouterCommand(ctx, args, ActionProfileList, nil)
	case "/sub_seturl":
		return b.dispatchSubSetURL(ctx, args)
	case "/sub_refresh":
		return b.runRouterCommand(ctx, args, ActionSubRefresh, nil)
	case "/sub_auto":
		return b.dispatchSubAuto(ctx, args)
	case "/sub_list":
		return b.runRouterCommand(ctx, args, ActionSubList, nil)
	case "/sub_setprimary":
		return b.dispatchSubSetRole(ctx, args, ActionSubSetPrimary)
	case "/sub_setbackup":
		return b.dispatchSubSetRole(ctx, args, ActionSubSetBackup)
	case "/set_primary_source":
		return b.dispatchSlotSource(ctx, args, ActionSetPrimarySource)
	case "/set_backup_source":
		return b.dispatchSlotSource(ctx, args, ActionSetBackupSource)
	case "/proxy0":
		return b.dispatchProxy0(ctx, args)
	case "/restart":
		return b.runRouterCommand(ctx, args, ActionDaemonRestart, nil)
	case "/ensure_core":
		return b.runRouterCommand(ctx, args, ActionEnsureCore, nil)
	case "/update_core":
		if len(args) < 1 {
			return "формат: /update_core <роутер> [vX.Y.Z|stable] [full|lite|superlite|auto]"
		}
		if why := b.agentTooOldForCore(args[0], args[1:]); why != "" {
			return args[0] + ": " + why
		}
		return b.runRouterCommand(ctx, args[:1], ActionUpdateCore, args[1:])
	case "/update":
		return b.runRouterCommand(ctx, args, ActionSelfUpdate, nil)
	case "/failover":
		return b.dispatchFailover(ctx, args)
	case "/watchdog":
		return b.dispatchWatchdog(ctx, args)
	case "/logs":
		if len(args) < 1 {
			return "формат: /logs <роутер> [N строк, по умолч. 200]"
		}
		return b.runRouterCommand(ctx, args[:1], ActionDaemonLog, args[1:])
	case "/ports":
		if len(args) != 3 {
			return "формат: /ports <роутер> <socks-порт> <http-порт>"
		}
		return b.runRouterCommand(ctx, args[:1], ActionSetPorts, args[1:])
	case "/routes":
		return b.dispatchRoutes(ctx, args)
	case "/dns":
		return b.dispatchDNS(ctx, args)
	default:
		return "неизвестная команда. Откройте /menu или /help"
	}
}

// dispatchDNS routes /dns <router> {show|test|preset <id> [dot|doh|both]|off}.
func (b *TelegramBot) dispatchDNS(ctx context.Context, args []string) string {
	usage := "формат: /dns <роутер> {show | test | preset <id> [dot|doh|both] | off}"
	if len(args) < 1 {
		return usage
	}
	rid := args[:1]
	if len(args) < 2 || args[1] == "show" {
		return b.runRouterCommand(ctx, rid, ActionDNSShow, nil)
	}
	switch args[1] {
	case "test":
		var targs []string
		if len(args) >= 3 && args[2] == "all" {
			targs = []string{"all"}
		}
		return b.runRouterCommand(ctx, rid, ActionDNSTest, targs)
	case "preset":
		if len(args) < 3 {
			return usage
		}
		mode := "both"
		if len(args) >= 4 {
			mode = args[3]
		}
		return b.runRouterCommand(ctx, rid, ActionDNSPreset, []string{args[2], mode})
	case "off":
		return b.runRouterCommand(ctx, rid, ActionDNSOff, nil)
	default:
		return usage
	}
}

// dispatchFailover routes /failover <router> show|set <key> <value>.
func (b *TelegramBot) dispatchFailover(ctx context.Context, args []string) string {
	usage := "формат: /failover <роутер> show | /failover <роутер> set <ключ> <значение>"
	if len(args) < 2 {
		return usage
	}
	routerID := args[:1]
	switch args[1] {
	case "show":
		return b.runRouterCommand(ctx, routerID, ActionFailoverShow, nil)
	case "set":
		if len(args) != 4 {
			return usage
		}
		return b.runRouterCommand(ctx, routerID, ActionFailoverSet, []string{args[2], args[3]})
	default:
		return usage
	}
}

// dispatchRoutes routes /routes <router> {list|show [name]|new <name> <entries…>|
// add <name> <entries…>|del <name> <entries…>|rm <name>|on <name>|off <name>}.
func (b *TelegramBot) dispatchRoutes(ctx context.Context, args []string) string {
	usage := "формат: /routes <роутер> {list | show [имя] | new <имя> <записи…> | add <имя> <записи…> | del <имя> <записи…> | rm <имя> | on <имя> | off <имя> | iface <имя> <ProxyN|WireguardN|OpkgTunN> | preset add <имя> [ip] | preset sync [<имя>|all]}"
	if len(args) < 2 {
		if len(args) == 1 {
			return b.runRouterCommand(ctx, args[:1], ActionRoutesList, nil)
		}
		return usage
	}
	rid := args[:1]
	switch args[1] {
	case "list":
		return b.runRouterCommand(ctx, rid, ActionRoutesList, nil)
	case "preset":
		if len(args) < 3 {
			return "готовые списки удобнее через кнопку 📦 Готовые списки в 📍 Маршруты.\n" + usage
		}
		switch args[2] {
		case "add":
			if len(args) < 4 {
				return usage
			}
			return b.runRouterCommand(ctx, rid, ActionRoutesPresetAdd, args[3:])
		case "sync":
			target := "all"
			if len(args) >= 4 {
				target = args[3]
			}
			return b.runRouterCommand(ctx, rid, ActionRoutesPresetSync, []string{target})
		default:
			return "готовые списки удобнее через кнопку 📦 Готовые списки в 📍 Маршруты.\n" + usage
		}
	case "show":
		return b.runRouterCommand(ctx, rid, ActionRoutesShow, args[2:])
	case "new", "add":
		if len(args) < 4 {
			return usage
		}
		return b.runRouterCommand(ctx, rid, ActionRoutesAdd, []string{args[2], strings.Join(args[3:], " ")})
	case "del":
		if len(args) < 4 {
			return usage
		}
		return b.runRouterCommand(ctx, rid, ActionRoutesDel, []string{args[2], strings.Join(args[3:], " ")})
	case "rm":
		if len(args) != 3 {
			return usage
		}
		return b.runRouterCommand(ctx, rid, ActionRoutesRemoveList, args[2:3])
	case "on", "off":
		if len(args) != 3 {
			return usage
		}
		return b.runRouterCommand(ctx, rid, ActionRoutesToggle, []string{args[2], args[1]})
	case "iface":
		if len(args) != 4 {
			return usage
		}
		return b.runRouterCommand(ctx, rid, ActionRoutesSetIface, []string{args[2], args[3]})
	default:
		return usage
	}
}

// dispatchWatchdog routes /watchdog <router> show|enable|disable|log.
func (b *TelegramBot) dispatchWatchdog(ctx context.Context, args []string) string {
	usage := "формат: /watchdog <роутер> show|enable|disable|log"
	if len(args) != 2 {
		return usage
	}
	routerID := args[:1]
	switch args[1] {
	case "show":
		return b.runRouterCommand(ctx, routerID, ActionWatchdogShow, nil)
	case "enable":
		return b.runRouterCommand(ctx, routerID, ActionWatchdogEnable, nil)
	case "disable":
		return b.runRouterCommand(ctx, routerID, ActionWatchdogDisable, nil)
	case "log":
		return b.runRouterCommand(ctx, routerID, ActionWatchdogLog, nil)
	default:
		return usage
	}
}

// dispatchProxy0 routes /proxy0 <router> [show|on|off|protocol <socks5|http>|interface <ProxyN>|mss <auto|off|N>];
// default is show.
func (b *TelegramBot) dispatchProxy0(ctx context.Context, args []string) string {
	usage := "формат: /proxy0 <роутер> [show|on|off|protocol socks5|http|interface Proxy0|mss auto|off|1200..1452|wg on|off|show|tun on|off|show]"
	if len(args) < 1 {
		return usage
	}
	if len(args) < 2 || args[1] == "show" {
		return b.runRouterCommand(ctx, args[:1], ActionProxy0Show, nil)
	}
	switch args[1] {
	case "on":
		return b.runRouterCommand(ctx, args[:1], ActionProxy0On, nil)
	case "off":
		return b.runRouterCommand(ctx, args[:1], ActionProxy0Off, nil)
	case "protocol":
		if len(args) != 3 {
			return usage
		}
		return b.runRouterCommand(ctx, args[:1], ActionProxy0Config, []string{args[2], ""})
	case "interface":
		if len(args) != 3 {
			return usage
		}
		return b.runRouterCommand(ctx, args[:1], ActionProxy0Config, []string{"", args[2]})
	case "mss":
		if len(args) != 3 {
			return usage
		}
		return b.runRouterCommand(ctx, args[:1], ActionSetMSS, []string{args[2]})
	case "wg":
		switch {
		case len(args) == 2 || args[2] == "show":
			return b.runRouterCommand(ctx, args[:1], ActionWGTransportShow, nil)
		case args[2] == "on":
			return b.runRouterCommand(ctx, args[:1], ActionWGTransportOn, nil)
		case args[2] == "off":
			return b.runRouterCommand(ctx, args[:1], ActionWGTransportOff, nil)
		default:
			return usage
		}
	case "tun":
		switch {
		case len(args) == 2 || args[2] == "show":
			return b.runRouterCommand(ctx, args[:1], ActionTunTransportShow, nil)
		case args[2] == "on":
			return b.runRouterCommand(ctx, args[:1], ActionTunTransportOn, nil)
		case args[2] == "off":
			return b.runRouterCommand(ctx, args[:1], ActionTunTransportOff, nil)
		default:
			return usage
		}
	default:
		return usage
	}
}

// normalizeCommand strips the "@botname" suffix Telegram appends to
// commands sent in group chats (e.g. "/menu@my_bot" -> "/menu").
func normalizeCommand(cmd string) string {
	if i := strings.IndexByte(cmd, '@'); i > 0 {
		return cmd[:i]
	}
	return cmd
}

func (b *TelegramBot) listRouters() string {
	routers := b.Store.Routers()
	if len(routers) == 0 {
		return "Роутеров пока нет. Добавьте: /add_router <id> [имя]"
	}
	var sb strings.Builder
	sb.WriteString("Роутеры:\n")
	for _, r := range routers {
		line := routerDot(r.LastPollAt) + " " + r.ID
		if r.Name != "" {
			line += " (" + r.Name + ")"
		}
		line += " — " + heardText(r)
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return strings.TrimRight(sb.String(), "\n")
}

// cmdAddRouter registers a router and sends back a short line plus the
// two agent-configure commands in their own copyable <pre> block. It
// sends directly (rather than returning a string) so the command block
// can carry HTML parse mode.
func (b *TelegramBot) cmdAddRouter(ctx context.Context, chatID int64, args []string) {
	if len(args) < 1 || args[0] == "" {
		b.sendMessage(ctx, chatID, "формат: /add_router <id> [имя]")
		return
	}
	id := args[0]
	if !ValidRouterID(id) {
		b.sendMessage(ctx, chatID, "id роутера: латиница, цифры, _ или -, до 32 символов")
		return
	}
	token, err := b.Store.AddRouter(id, strings.Join(args[1:], " "))
	if err != nil {
		b.sendMessage(ctx, chatID, fmt.Sprintf("не добавлено: %v", err))
		return
	}
	b.sendConfigureHint(ctx, chatID, id, token)
}

// sendConfigureHint posts the "run this on the router" block: one line of
// context, then the commands alone in a <pre> block so Telegram shows a
// copy button on the block itself.
func (b *TelegramBot) sendConfigureHint(ctx context.Context, chatID int64, id, token string) {
	b.sendMessageHTML(ctx, chatID,
		fmt.Sprintf("Роутер %s — выполните на нём:\n%s", id, htmlPre(b.agentConfigureLines(id, token))),
		routerCardKB(id))
}

func (b *TelegramBot) dispatchRemoveRouter(args []string) string {
	if len(args) != 1 || args[0] == "" {
		return "формат: /remove_router <id>"
	}
	if err := b.Store.RemoveRouter(args[0]); err != nil {
		return fmt.Sprintf("не удалено: %v", err)
	}
	return fmt.Sprintf("роутер %q убран из реестра. Агент на самом роутере не трогается.", args[0])
}

func (b *TelegramBot) dispatchRename(args []string) string {
	if len(args) < 1 || args[0] == "" {
		return "формат: /rename <id> <новое имя>"
	}
	name := strings.TrimSpace(strings.Join(args[1:], " "))
	if name == "" {
		name = args[0]
	}
	if err := b.Store.RenameRouter(args[0], name); err != nil {
		return fmt.Sprintf("не переименовано: %v", err)
	}
	return "✅ теперь: " + name
}

// agentConfigureLines is the command block to run on a router to bind it
// to this control server. With a domain configured, the fingerprint arg
// is omitted -- `agent configure` accepts 3 or 4 args -- since routers
// dialing a domain trust the ACME-issued certificate the ordinary CA
// way instead of pinning a leaf hash (see internal/botcontrol/agent.go's
// newAgentClient).
//
// The restart line matters more than it looks: `agent configure` and
// `agent enable` only write config.json -- a daemon that's already
// running (this is a reconfigure, e.g. after 📦 Установка агента on an
// existing router, not a fresh install) keeps using the
// AgentOptions/*http.Client it built at its own startup and won't pick
// up a changed URL/fingerprint until restarted; there's no SIGHUP-live-
// reload path for agent settings the way there is for RCI/failover
// tunables. Harmless to include on a fresh install too -- rc.func's
// restart is stop-if-running-then-start, so it's really just "start"
// when nothing is running yet.
func (b *TelegramBot) agentConfigureLines(id, token string) string {
	const restart = "/opt/etc/init.d/S99keenetic-xray restart"
	if b.Domain != "" {
		return fmt.Sprintf("keenetic-xray agent configure %s %s %s\nkeenetic-xray agent enable\n%s",
			b.serverURL(), id, token, restart)
	}
	return fmt.Sprintf("keenetic-xray agent configure %s %s %s %s\nkeenetic-xray agent enable\n%s",
		b.serverURL(), id, b.Fingerprint, token, restart)
}

// serverURL is what routers should dial.
func (b *TelegramBot) serverURL() string { return RouterURL(b.ServerURL, b.ListenAddr) }

// RouterURL is the address for the routers of a server that listens on listenAddr.
// publicURL (config public_url) wins; otherwise it's the port plus, when the listen
// host is a wildcard, the machine's outbound IP -- a placeholder if that can't be
// determined.
func RouterURL(publicURL, listenAddr string) string {
	if publicURL != "" {
		return publicURL
	}
	host, port := "", "8443"
	if h, p, err := net.SplitHostPort(listenAddr); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(listenAddr, ":") {
		port = strings.TrimPrefix(listenAddr, ":")
	}
	switch host {
	case "", "0.0.0.0", "::":
		if ip := detectOutboundIP(); ip != "" {
			host = ip
		} else {
			host = "<адрес-сервера>"
		}
	}
	return "https://" + net.JoinHostPort(host, port)
}

// detectOutboundIP returns the local address the kernel would use to
// reach the public internet. The UDP "connect" sends nothing; it only
// forces a route lookup and a socket bind, so it works offline-ish and
// returns "" only when there is no route at all.
func detectOutboundIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return ""
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
		return addr.IP.String()
	}
	return ""
}

func (b *TelegramBot) dispatchSwitch(ctx context.Context, args []string) string {
	if len(args) != 2 {
		return "формат: /switch <роутер> primary|backup"
	}
	switch args[1] {
	case "primary":
		return b.runRouterCommand(ctx, args[:1], ActionSwitchPrimary, nil)
	case "backup":
		return b.runRouterCommand(ctx, args[:1], ActionSwitchBackup, nil)
	default:
		return "формат: /switch <роутер> primary|backup"
	}
}

func (b *TelegramBot) dispatchSubSetURL(ctx context.Context, args []string) string {
	if len(args) < 2 {
		return "формат: /sub_seturl <роутер> <url>"
	}
	return b.runRouterCommand(ctx, args[:1], ActionSubSetURL, []string{args[1]})
}

func (b *TelegramBot) dispatchSubAuto(ctx context.Context, args []string) string {
	if len(args) < 1 || len(args) > 2 {
		return "формат: /sub_auto <роутер> [off|on|<часы>]"
	}
	return b.runRouterCommand(ctx, args[:1], ActionSubAuto, args[1:])
}

func (b *TelegramBot) dispatchSubSetRole(ctx context.Context, args []string, action string) string {
	if len(args) != 2 {
		return "формат: /sub_setprimary|/sub_setbackup <роутер> <индекс>"
	}
	if _, err := strconv.Atoi(args[1]); err != nil {
		return fmt.Sprintf("неверный индекс %q", args[1])
	}
	return b.runRouterCommand(ctx, args[:1], action, []string{args[1]})
}

// dispatchSlotSource handles /set_primary_source|/set_backup_source
// <router> <vless|url> [selector]. The source value is redacted in the
// router's reply.
func (b *TelegramBot) dispatchSlotSource(ctx context.Context, args []string, action string) string {
	if len(args) < 2 {
		return "формат: /set_primary_source|/set_backup_source <роутер> <vless://…|http(s)://…> [селектор]"
	}
	cmdArgs := []string{args[1]}
	if len(args) > 2 {
		cmdArgs = append(cmdArgs, strings.Join(args[2:], " "))
	}
	return b.runRouterCommand(ctx, args[:1], action, cmdArgs)
}

// runRouterCommand enqueues action for the router named in args[0], then
// waits up to resultTimeout for that router to answer.
func (b *TelegramBot) runRouterCommand(ctx context.Context, args []string, action string, cmdArgs []string) string {
	if len(args) < 1 || args[0] == "" {
		return "формат: не указан id роутера"
	}
	routerID := args[0]
	if !b.Store.HasRouter(routerID) {
		return fmt.Sprintf("нет такого роутера %q. Список: /routers", routerID)
	}

	out, answered, errText := b.enqueueAndWait(ctx, routerID, action, cmdArgs)
	switch {
	case !answered:
		return fmt.Sprintf("%s: %s", routerID, errText)
	case errText != "":
		return fmt.Sprintf("%s: ошибка: %s", routerID, errText)
	default:
		return fmt.Sprintf("%s: %s", routerID, out)
	}
}
