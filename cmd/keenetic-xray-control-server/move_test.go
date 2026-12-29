package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"golang.org/x/crypto/acme/autocert"
)

// chatTelegram is one chat with the bot at Telegram, which outlives the servers of the
// bot. An update is there until one after it is asked for, as in reality.
type chatTelegram struct {
	mu       sync.Mutex
	updates  []map[string]any
	lastID   int
	messages []chatMessage
	files    map[string][]byte
	leaving  func() // called when a server says goodbye
}

type chatMessage struct {
	id      int
	text    string // or the caption
	buttons []string
	fileID  string
}

const chat = 1001

func newChatTelegram(t *testing.T, addr string) *chatTelegram {
	t.Helper()
	tg := &chatTelegram{files: map[string][]byte{}}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(tg)
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	telegramAPI, githubAPI = srv.URL, srv.URL+"/github"
	t.Cleanup(func() { telegramAPI, githubAPI = "", "" })
	return tg
}

func (tg *chatTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	if _, id, ok := strings.Cut(r.URL.Path, "/file/bot"); ok {
		_, id, _ = strings.Cut(id, "/")
		_, _ = w.Write(tg.files[id])
		return
	}
	var in struct {
		MessageID int    `json:"message_id"`
		FileID    string `json:"file_id"`
		Text      string `json:"text"`
		Markup    struct {
			Rows [][]struct {
				Data string `json:"callback_data"`
			} `json:"inline_keyboard"`
		} `json:"reply_markup"`
	}
	method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	m := chatMessage{}
	if method == "sendDocument" {
		file, header, err := r.FormFile("document")
		if err != nil {
			panic(err)
		}
		m.fileID = header.Filename
		tg.files[m.fileID], _ = io.ReadAll(file)
		in.Text = r.FormValue("caption")
		_ = json.Unmarshal([]byte(r.FormValue("reply_markup")), &in.Markup)
	} else {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	m.text = in.Text
	for _, row := range in.Markup.Rows {
		for _, button := range row {
			m.buttons = append(m.buttons, button.Data)
		}
	}
	var result any = true
	switch method {
	case "getUpdates":
		if tg.leaving != nil && r.URL.Query().Get("timeout") == "0" {
			tg.leaving()
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		tg.updates = slices.DeleteFunc(tg.updates, func(u map[string]any) bool { return u["update_id"].(int) < offset })
		result = slices.Clone(tg.updates)
		if len(tg.updates) == 0 {
			tg.mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			tg.mu.Lock()
		}
	case "getFile":
		result = map[string]any{"file_path": in.FileID}
	case "sendMessage", "sendDocument":
		tg.lastID++
		m.id = tg.lastID
		tg.messages = append(tg.messages, m)
		result = map[string]any{"message_id": m.id}
	case "editMessageText":
		i := slices.IndexFunc(tg.messages, func(m chatMessage) bool { return m.id == in.MessageID })
		m.id = in.MessageID
		tg.messages[i] = m
	case "forwardMessage":
		i := slices.IndexFunc(tg.messages, func(m chatMessage) bool { return m.id == in.MessageID })
		tg.lastID++
		m = tg.messages[i]
		m.id = tg.lastID
		tg.messages = append(tg.messages, m)
		result = map[string]any{"message_id": m.id, "document": map[string]any{"file_id": m.fileID}}
	case "deleteMessage":
		tg.messages = slices.DeleteFunc(tg.messages, func(m chatMessage) bool { return m.id == in.MessageID })
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result})
}

func (tg *chatTelegram) push(kind string, what map[string]any) {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	tg.lastID++
	tg.updates = append(tg.updates, map[string]any{"update_id": tg.lastID, kind: what})
}

func (tg *chatTelegram) say(text string) {
	tg.push("message", map[string]any{"message_id": 1, "chat": map[string]any{"id": chat}, "text": text})
}

func (tg *chatTelegram) send(name string, file []byte) {
	tg.mu.Lock()
	tg.files[name] = file
	tg.mu.Unlock()
	tg.push("message", map[string]any{"message_id": 1, "chat": map[string]any{"id": chat}, "document": map[string]any{"file_id": name, "file_name": name}})
}

// tap is on the button of m whose data begins with that. Telegram leaves out what the
// message is, as it does with an old one.
func (tg *chatTelegram) tap(t *testing.T, m chatMessage, data string) {
	t.Helper()
	i := slices.IndexFunc(m.buttons, func(b string) bool { return strings.HasPrefix(b, data) })
	if i < 0 {
		t.Fatalf("no button %s: %v under\n%s", data, m.buttons, m.text)
	}
	tg.push("callback_query", map[string]any{"id": "1", "data": m.buttons[i],
		"message": map[string]any{"message_id": m.id, "chat": map[string]any{"id": chat}, "date": 0}})
}

// see waits for a message with all of that in it.
func (tg *chatTelegram) see(t *testing.T, parts ...string) chatMessage {
	t.Helper()
	var got chatMessage
	waitFor(t, "a message with "+strings.Join(parts, " / "), 15*time.Second, func() bool {
		tg.mu.Lock()
		defer tg.mu.Unlock()
		for _, m := range tg.messages {
			if !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(m.text, p) }) {
				got = m
				return true
			}
		}
		return false
	})
	return got
}

// testServer is a machine with a server on it.
type testServer struct {
	path string
	cfg  settings
	stop context.CancelFunc
	end  chan error
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func newTestServer(t *testing.T, chats ...int64) *testServer {
	t.Helper()
	dir := t.TempDir()
	s := &testServer{path: filepath.Join(dir, "etc", "config.json"), cfg: settings{
		ListenAddr: "127.0.0.1:" + freePort(t),
		CertPath:   filepath.Join(dir, "etc", "server.crt"), KeyPath: filepath.Join(dir, "etc", "server.key"),
		QueuePath: filepath.Join(dir, "lib", "queue.json"), AutocertCacheDir: filepath.Join(dir, "lib", "autocert-cache"),
		TelegramToken: "1:t", AllowedChatIDs: chats,
	}}
	return s
}

func (s *testServer) start(t *testing.T) {
	t.Helper()
	if s.end == nil {
		if err := s.cfg.save(s.path); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.stop, s.end = cancel, make(chan error, 1)
	go func() { s.end <- serve(ctx, s.path) }()
	t.Cleanup(cancel)
}

func (s *testServer) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.end:
		s.end <- nil
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the server does not end")
		return nil
	}
}

// poll is what a router does, with the token and the trust it has been set up with.
func poll(address, id, token string, trust *tls.Config) error {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: trust, DisableKeepAlives: true}}
	req, _ := http.NewRequest(http.MethodPost, "https://"+address+"/agent/poll", nil)
	req.Header.Set(botcontrol.RouterIDHeader, id)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}

// The server moves to another machine: the copy is made on the old one, and restored
// on the new one from the button under it, with the old one gone. The router notices
// nothing.
func TestMove(t *testing.T) {
	tg := newChatTelegram(t, "127.0.0.1:0")
	ca := newFakeACME(t, e2eDomain, 90*24*time.Hour)
	resolveTo(t, "198.51.100.7")

	old := newTestServer(t, chat, 1002)
	_, port, _ := net.SplitHostPort(old.cfg.ListenAddr)
	old.cfg.Domain, old.cfg.PublicURL = e2eDomain, "https://"+e2eDomain+":"+port
	ca.seedCache(t, autocert.DirCache(old.cfg.AutocertCacheDir), 80*24*time.Hour)
	old.start(t)
	tg.see(t, "Сервер запущен", "добавить их можно")
	tg.say("/add_router home Дом")
	tg.see(t, "keenetic-xray agent configure "+old.cfg.PublicURL+" home ")
	store, err := botcontrol.LoadStore(old.cfg.QueuePath)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := store.TokenFor("home")
	trust := &tls.Config{RootCAs: ca.roots(), ServerName: e2eDomain}
	waitFor(t, "the router at the old server", 10*time.Second, func() bool { return poll(old.cfg.ListenAddr, "home", token, trust) == nil })

	tg.say("/backup")
	tg.tap(t, tg.see(t, "Копия настроек сервера", "роутеры (1)"), "cpysend")
	sent := tg.see(t, "Настройки сервера бота", "chat ID — "+strconv.Itoa(chat), "A-запись домена "+e2eDomain)
	old.stop()
	if err := old.wait(t); err != nil {
		t.Fatal(err)
	}

	now := newTestServer(t, chat)
	if err := os.MkdirAll(filepath.Dir(now.cfg.QueuePath), 0o700); err != nil {
		t.Fatal(err)
	}
	now.start(t)
	tg.tap(t, sent, "cpyread")
	question := tg.see(t, "Восстановить настройки", "Роутеры: Дом.", old.cfg.PublicURL, "ещё чаты: 1002")
	if poll(now.cfg.ListenAddr, "home", token, &tls.Config{InsecureSkipVerify: true}) == nil {
		t.Error("it has restored before it was told to")
	}
	tg.tap(t, question, "cpyyes")
	if err := now.wait(t); !errors.Is(err, errRestart) {
		t.Fatalf("serve: %v", err)
	}
	now.start(t)
	tg.see(t, "Настройки восстановлены из копии", "Роутеров: 1", "A-запись домена "+e2eDomain, "systemctl disable")

	waitFor(t, "the router at the new server", 10*time.Second, func() bool { return poll(old.cfg.ListenAddr, "home", token, trust) == nil })
	cert, err := tls.LoadX509KeyPair(old.cfg.CertPath, old.cfg.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	pinned := &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
		if !bytes.Equal(cs.PeerCertificates[0].Raw, cert.Certificate[0]) {
			return errors.New("another certificate")
		}
		return nil
	}}
	if err := poll(old.cfg.ListenAddr, "home", token, pinned); err != nil {
		t.Errorf("a router that has pinned the fingerprint: %v", err)
	}
	got, err := loadSettings(now.path)
	if err != nil {
		t.Fatal(err)
	}
	if got.TelegramToken != now.cfg.TelegramToken || got.QueuePath != now.cfg.QueuePath || !slices.Equal(got.AllowedChatIDs, []int64{chat, 1002}) {
		t.Errorf("settings: %+v", got)
	}

	// The file does it as well, but there is nothing left to restore.
	tg.mu.Lock()
	file := tg.files[sent.fileID]
	tg.mu.Unlock()
	tg.send("saved.json", file)
	tg.see(t, "взять нечего", "(1)")
	now.stop()
	if err := now.wait(t); err != nil {
		t.Fatal(err)
	}
	tg.mu.Lock()
	defer tg.mu.Unlock()
	for _, m := range tg.messages {
		if strings.Contains(m.text, "Этой копии у меня уже нет") {
			t.Error("the tap has come to the next process again")
		}
	}
}

// The new server as it is installed: another user, a sandbox, systemd. It is
// packaging/server/test-install.sh that runs this, on a machine to throw away.
func TestMove_InstalledServer(t *testing.T) {
	unit, telegram := os.Getenv("KEENETIC_XRAY_CS_TEST_UNIT"), os.Getenv("KEENETIC_XRAY_CS_TEST_TELEGRAM")
	if unit == "" {
		t.Skip("there is no installed server")
	}
	output := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		return string(out)
	}
	path := os.Getenv("KEENETIC_XRAY_CS_CONFIG")
	was, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	process := output("systemctl", "show", "-p", "MainPID", "-p", "NRestarts", unit)
	files := output("stat", "-c", "%n %U %a", path, was.KeyPath)

	ca := newFakeACME(t, e2eDomain, 90*24*time.Hour)
	old := newMover(t, "https://"+e2eDomain+":8443", "home")
	old.cfg.Domain = e2eDomain
	ca.seedCache(t, autocert.DirCache(old.cfg.AutocertCacheDir), 80*24*time.Hour)
	token, _ := old.store.TokenFor("home")

	tg := newChatTelegram(t, telegram)
	tg.send("settings.json", old.mustMake(t))
	tg.tap(t, tg.see(t, "Восстановить настройки", "Роутеры: home."), "cpyyes")
	tg.see(t, "Настройки восстановлены из копии", e2eDomain)

	host, _, _ := net.SplitHostPort(was.ListenAddr)
	_, port, _ := net.SplitHostPort(old.cfg.ListenAddr)
	waitFor(t, "the router", 10*time.Second, func() bool {
		err = poll(net.JoinHostPort(host, port), "home", token, &tls.Config{RootCAs: ca.roots(), ServerName: e2eDomain})
		return err == nil
	})
	if got := output("systemctl", "show", "-p", "MainPID", "-p", "NRestarts", unit); got != process {
		t.Errorf("systemd had to start it again:\n%swas\n%s", got, process)
	}
	if got := output("stat", "-c", "%n %U %a", path, was.KeyPath); got != files {
		t.Errorf("owners and modes:\n%swere\n%s", got, files)
	}
}

// resolveTo is what every domain leads to, nothing at all without an address.
func resolveTo(t *testing.T, addrs ...string) {
	t.Helper()
	before := lookupHost
	lookupHost = func(string) ([]string, error) {
		if len(addrs) == 0 {
			return nil, errors.New("no such host")
		}
		return addrs, nil
	}
	t.Cleanup(func() { lookupHost = before })
}

// newMover is a server that is not running, for the routers to look for at url.
func newMover(t *testing.T, url string, routers ...string) *mover {
	t.Helper()
	s := newTestServer(t, chat)
	s.cfg.PublicURL = url
	if err := s.cfg.save(s.path); err != nil {
		t.Fatal(err)
	}
	if _, err := botcontrol.LoadOrGenerateCert(s.cfg.CertPath, s.cfg.KeyPath, "test"); err != nil {
		t.Fatal(err)
	}
	store, err := botcontrol.LoadStore(s.cfg.QueuePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range routers {
		if _, err := store.AddRouter(id, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(store.SeedRoutersFromConfig(nil), store.Flush()); err != nil { // as serve does
		t.Fatal(err)
	}
	return &mover{configPath: s.path, cfg: s.cfg, store: store, notePath: filepath.Join(filepath.Dir(s.cfg.QueuePath), "restored.txt"), restart: func() {}}
}

func (m *mover) mustMake(t *testing.T) []byte {
	t.Helper()
	file, err := m.Make(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// onDisk is every file of the server.
func (m *mover) onDisk(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, dir := range []string{filepath.Dir(m.configPath), filepath.Dir(m.notePath)} {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			files[path] = string(data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// A server that routers have connected to takes more of them, and no more than that.
func TestRestore_ServerInUse(t *testing.T) {
	file := newMover(t, "https://"+e2eDomain+":8443", "home", "dacha").mustMake(t)
	m := newMover(t, "https://203.0.113.5:8443", "home", "spare")
	if _, err := m.store.Dequeue("home"); err != nil {
		t.Fatal(err)
	}
	token, _ := m.store.TokenFor("home")
	before := m.onDisk(t)
	text, ask, err := m.Plan(context.Background(), file)
	if err != nil || !ask || !strings.Contains(text, "Новые: dacha.") {
		t.Fatalf("plan: %q, %v, %v", text, ask, err)
	}
	text, then, err := m.Restore(context.Background(), file)
	if err != nil || then != nil {
		t.Fatalf("restore: %v, restart: %v", err, then != nil)
	}
	for _, part := range []string{"добавлены: dacha.", "Сами сюда не придут: dacha.", "Установка агента"} {
		if !strings.Contains(text, part) {
			t.Errorf("no %s in %q", part, text)
		}
	}
	if got, _ := m.store.TokenFor("home"); got != token {
		t.Error("a router that is connected got another token")
	}
	for path, data := range m.onDisk(t) {
		if data != before[path] && !strings.Contains(filepath.Base(path), "queue.json") {
			t.Errorf("%s has changed", path)
		}
	}
	if text, ask, err := m.Plan(context.Background(), file); err != nil || ask {
		t.Errorf("once more: %q, %v, %v", text, ask, err)
	}
}

// An IP address belongs to the machine, so the new server keeps its own, and the
// routers have to be told.
func TestRestore_AddressIsAnIP(t *testing.T) {
	file := newMover(t, "https://198.51.100.7:8443", "home").mustMake(t)
	for url, want := range map[string]string{
		"":                         "по IP-адресу 198.51.100.7, сами они сюда не придут",
		"https://203.0.113.5:8443": "по IP-адресу 198.51.100.7, сами они сюда не придут",
	} {
		m := newMover(t, url)
		if _, _, err := m.Restore(context.Background(), file); err != nil {
			t.Fatal(err)
		}
		got, err := loadSettings(m.configPath)
		if err != nil {
			t.Fatal(err)
		}
		if got.PublicURL != url || got.ListenAddr != m.cfg.ListenAddr || got.Domain != "" {
			t.Errorf("settings: %+v", got)
		}
		if note := takeNote(m.notePath); !strings.Contains(note, want) || takeNote(m.notePath) != "" {
			t.Errorf("note: %q", note)
		}
	}
}

func TestRestore_WhatIsLeft(t *testing.T) {
	for _, tc := range []struct {
		old, here string
		dns       []string
		want      string
	}{
		{"https://bot.example.com:8443", "203.0.113.5:8443", []string{"198.51.100.7"}, "на адрес этого сервера: 203.0.113.5. Сейчас она ведёт на 198.51.100.7."},
		{"https://bot.example.com:8443", "203.0.113.5:8443", nil, "на адрес этого сервера: 203.0.113.5. Когда"},
		{"https://bot.example.com:8443", "203.0.113.5:8443", []string{"2001:db8::5", "203.0.113.5"}, "уже ведёт сюда"},
		{"https://bot.example.com:8443", "192.168.1.5:8443", []string{"198.51.100.7"}, "Проверь, что A-запись домена bot.example.com ведёт на этот сервер"},
		{"https://198.51.100.7:8443", "203.0.113.5:8443", nil, "На каждом выполни строку"},
		{"https://203.0.113.5:8443", "203.0.113.5:8443", nil, "Адрес сервера прежний"},
	} {
		resolveTo(t, tc.dns...)
		p := &move{from: &serverCopy{PublicURL: tc.old, Routers: map[string]botcontrol.RouterRecord{"home": {}}},
			next: settings{ListenAddr: tc.here, PublicURL: tc.old}, known: true}
		if strings.Contains(tc.want, "выполни") {
			p.next.PublicURL = ""
		}
		if got := p.whatIsLeft(); !strings.Contains(got, tc.want) {
			t.Errorf("%s, now %s, DNS %v: %q, want %q", tc.old, tc.here, tc.dns, got, tc.want)
		}
	}
}

// The machine was installed anew and has kept its IP address, but not the port.
func TestRestore_SameIPOtherPort(t *testing.T) {
	from := newMover(t, "", "home")
	file := from.mustMake(t)
	m := newMover(t, "")
	if _, _, err := m.Restore(context.Background(), file); err != nil {
		t.Fatal(err)
	}
	got, err := loadSettings(m.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.ListenAddr != from.cfg.ListenAddr || got.PublicURL != from.url() {
		t.Errorf("settings: %+v, want the address %s", got, from.cfg.ListenAddr)
	}
	if note := takeNote(m.notePath); !strings.Contains(note, "Адрес сервера прежний") {
		t.Errorf("note: %s", note)
	}
}

// Some routers were connected by the IP address before the server had a domain.
func TestRestore_SomeDialTheIP(t *testing.T) {
	resolveTo(t, "198.51.100.7")
	from := newMover(t, "", "home", "dacha", "never")
	from.cfg.Domain = e2eDomain // and no public_url, which is optional
	_, port, _ := net.SplitHostPort(from.cfg.ListenAddr)
	from.store.NoteDials("home", strings.ToUpper(e2eDomain)+":"+port)
	from.store.NoteDials("dacha", "198.51.100.7:"+port)
	file := from.mustMake(t)
	m := newMover(t, "")
	if _, _, err := m.Restore(context.Background(), file); err != nil {
		t.Fatal(err)
	}
	if got, err := loadSettings(m.configPath); err != nil || got.Domain != e2eDomain || got.PublicURL != "https://"+e2eDomain+":"+port {
		t.Errorf("settings: %+v, %v", got, err)
	}
	note := takeNote(m.notePath)
	for _, part := range []string{"Сами сюда не придут: dacha. ", "A-запись домена " + e2eDomain, "остальные роутеры подключатся сами. Порт " + port} {
		if !strings.Contains(note, part) {
			t.Errorf("no %q in the note:\n%s", part, note)
		}
	}
	for _, id := range []string{"home", "never"} {
		from.store.NoteDials(id, "198.51.100.7")
	}
	if _, _, err := m.Restore(context.Background(), from.mustMake(t)); err != nil {
		t.Fatal(err)
	}
	if note := takeNote(m.notePath); !strings.Contains(note, "Сами сюда не придут: dacha, home, never. ") || !strings.Contains(note, "эта строка сработает") {
		t.Errorf("note when it is all of them:\n%s", note)
	}
}

// Routers that are added to a server in use come by themselves only if they know its
// certificate.
func TestRestore_ServerInUse_WhoComes(t *testing.T) {
	const url = "https://" + e2eDomain + ":8443"
	for name, tc := range map[string]struct {
		domain, dials string
		sameCert      bool
		come          bool
	}{
		"pinned to another certificate": {},
		"pinned to this one":            {sameCert: true, come: true},
		"by the domain":                 {domain: e2eDomain, come: true},
		"by the domain, another port":   {domain: e2eDomain, dials: e2eDomain + ":9443"},
		"pinned, by an old IP":          {sameCert: true, dials: "198.51.100.7:8443"},
	} {
		from, m := newMover(t, url, "home", "new"), newMover(t, url, "home")
		from.cfg.Domain, m.cfg.Domain = tc.domain, tc.domain
		if err := m.cfg.save(m.configPath); err != nil {
			t.Fatal(err)
		}
		if tc.dials != "" {
			from.store.NoteDials("new", tc.dials)
		}
		if tc.sameCert {
			for to, path := range map[string]string{m.cfg.CertPath: from.cfg.CertPath, m.cfg.KeyPath: from.cfg.KeyPath} {
				data, err := os.ReadFile(path)
				if err := errors.Join(err, os.WriteFile(to, data, 0o600)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := m.store.Dequeue("home"); err != nil {
			t.Fatal(err)
		}
		text, _, err := m.Restore(context.Background(), from.mustMake(t))
		if err != nil || strings.Contains(text, "Подключатся сами") != tc.come {
			t.Errorf("%s: %s, %v", name, text, err)
		}
	}
}

// What setup has changed since the server was started stays.
func TestRestore_KeepsWhatSetupHasChanged(t *testing.T) {
	file := newMover(t, "https://"+e2eDomain+":8443", "home").mustMake(t)
	m := newMover(t, "")
	edited := m.cfg
	edited.TelegramToken, edited.AllowedChatIDs = "2:new", []int64{chat, 7}
	if err := edited.save(m.configPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Restore(context.Background(), file); err != nil {
		t.Fatal(err)
	}
	if got, err := loadSettings(m.configPath); err != nil || got.TelegramToken != "2:new" || !slices.Equal(got.AllowedChatIDs, []int64{chat, 7}) {
		t.Errorf("settings: %+v, %v", got, err)
	}
}

// Whoever stops the server while it restarts means it.
func TestRestore_StoppedMeanwhile(t *testing.T) {
	tg := newChatTelegram(t, "127.0.0.1:0")
	resolveTo(t)
	s := newTestServer(t, chat)
	s.start(t)
	tg.mu.Lock()
	tg.leaving = s.stop
	tg.mu.Unlock()
	tg.send("copy.json", newMover(t, "https://"+e2eDomain+":8443", "home").mustMake(t))
	tg.tap(t, tg.see(t, "Восстановить настройки"), "cpyyes")
	if err := s.wait(t); err != nil {
		t.Errorf("serve: %v", err)
	}
}

// The port of the old server has to be free here. If not, nothing is changed.
func TestRestore_PortTaken(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	from := newMover(t, "https://"+e2eDomain+":8443", "home")
	from.cfg.ListenAddr = l.Addr().String()
	file := from.mustMake(t)
	m := newMover(t, "")
	before := m.onDisk(t)
	_, port, _ := net.SplitHostPort(from.cfg.ListenAddr)
	if _, _, err := m.Plan(context.Background(), file); err == nil || !strings.Contains(err.Error(), port) {
		t.Errorf("plan: %v", err)
	}
	if _, _, err := m.Restore(context.Background(), file); err == nil {
		t.Error("restored")
	}
	if after := m.onDisk(t); len(after) != len(before) || m.store.HasRouter("home") {
		t.Errorf("something has changed: %v", after)
	}
	l.Close()
	if _, then, err := m.Restore(context.Background(), file); err != nil || then == nil {
		t.Fatalf("with the port free: %v", err)
	}
	if got, err := loadSettings(m.configPath); err != nil || got.ListenAddr != "127.0.0.1:"+port {
		t.Errorf("settings: %+v, %v", got, err)
	}
}

func TestReadCopy_Bad(t *testing.T) {
	good := string(newMover(t, "https://bot.example.com:8443", "home").mustMake(t))
	other := string(newMover(t, "https://bot.example.com:8443", "home").mustMake(t))
	if _, err := readCopy([]byte(good)); err != nil {
		t.Fatal(err)
	}
	field := func(file, name string) string {
		_, rest, _ := strings.Cut(file, `"`+name+`": `)
		value, _, _ := strings.Cut(rest, "\n")
		return value
	}
	for name, tc := range map[string]struct {
		file string
		want string // "" -> it is no copy
	}{
		"a tunnel":            {"[Interface]\nPrivateKey = x\n", ""},
		"other JSON":          {`{"version": 1, "routers": {}}`, ""},
		"nothing":             {"", ""},
		"cut off":             {good[:len(good)/2], "повреждён"},
		"of a newer server":   {strings.Replace(good, `"version": 1`, `"version": 2`, 1), "сначала обнови"},
		"bad router":          {strings.Replace(good, `"home"`, `"../home"`, 1), "роутер"},
		"router w/o a token":  {strings.Replace(good, `"token": "`, `"was": "`, 1), "роутер"},
		"w/o an address":      {strings.Replace(good, `"https://bot.example.com:8443"`, `""`, 1), "нет адреса"},
		"with another's key":  {strings.Replace(good, field(good, "key"), field(other, "key"), 1), "сертификат"},
		"with a cut-off cert": {strings.Replace(good, `-----END CERTIFICATE-----`, ``, 1), "сертификат"},
	} {
		if tc.file == good {
			t.Fatalf("%s: the test does not test it", name)
		}
		_, err := readCopy([]byte(tc.file))
		if notOne := errors.Is(err, botcontrol.ErrNotACopy); err == nil || notOne != (tc.want == "") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReplaceFiles_AllOrNone(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, path := range []string{a, b} {
		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want string) {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 2 {
			t.Fatalf("files: %v, %v", files, err)
		}
		for _, path := range []string{a, b} {
			if data, err := os.ReadFile(path); err != nil || string(data) != want {
				t.Errorf("%s: %q, %v, want %s", path, data, err, want)
			}
		}
	}
	if err := replaceFiles([]newFile{{a, []byte("new")}, {b, []byte("new")}, {filepath.Join(dir, "none", "c"), nil}}); err == nil {
		t.Error("no error")
	}
	expect("old")
	if err := replaceFiles([]newFile{{a, []byte("new")}, {b, []byte("new")}}); err != nil {
		t.Error(err)
	}
	expect("new")
}

func TestAdoptDomainCert(t *testing.T) {
	const day = 24 * time.Hour
	ctx := context.Background()
	ca := newFakeACME(t, e2eDomain, 90*day)
	cert := func(left time.Duration) []byte {
		cache := autocert.DirCache(t.TempDir())
		ca.seedCache(t, cache, left)
		data, err := cache.Get(ctx, e2eDomain)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	fresh, older, expired := cert(80*day), cert(40*day), cert(-day)
	for name, tc := range map[string]struct {
		domain          string
		have, new, want []byte
	}{
		"none yet":           {e2eDomain, nil, fresh, fresh},
		"an older one":       {e2eDomain, older, fresh, fresh},
		"a newer one":        {e2eDomain, fresh, older, fresh},
		"expired":            {e2eDomain, nil, expired, nil},
		"none in the copy":   {e2eDomain, nil, nil, nil},
		"for another domain": {"other.example.com", nil, fresh, nil},
	} {
		cache := autocert.DirCache(t.TempDir())
		if tc.have != nil {
			if err := cache.Put(ctx, tc.domain, tc.have); err != nil {
				t.Fatal(err)
			}
		}
		if err := adoptDomainCert(ctx, cache, tc.domain, tc.new); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got, _ := cache.Get(ctx, tc.domain); !bytes.Equal(got, tc.want) {
			t.Errorf("%s: wrong certificate", name)
		}
	}
}
