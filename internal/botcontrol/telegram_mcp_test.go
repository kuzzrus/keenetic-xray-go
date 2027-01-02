package botcontrol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
)

func TestMCPOwner(t *testing.T) {
	b := TelegramBot{AllowedChats: map[int64]bool{7: true, -42: true}}
	owner := tgChat{ID: 7, Type: "private"}
	if !b.mcpOwner(owner, tgSender{7}) {
		t.Fatal("owner blocked")
	}
	for _, c := range []tgChat{{ID: 7}, {ID: 7, Type: "group"}, {ID: -42, Type: "group"}, {ID: 8, Type: "private"}} {
		if b.mcpOwner(c, tgSender{c.ID}) {
			t.Fatal("wrong chat")
		}
	}
	if b.mcpOwner(owner, tgSender{8}) {
		t.Fatal("wrong sender")
	}
	b.AllowedChats[8] = true
	if b.mcpOwner(owner, tgSender{7}) {
		t.Fatal("ambiguous owner")
	}
	b.MCPOwnerID = 7
	if !b.mcpOwner(owner, tgSender{7}) || b.mcpOwner(tgChat{Type: "private", ID: 8}, tgSender{8}) {
		t.Fatal("owner override")
	}
}

func TestMCPSecretDelivery(t *testing.T) {
	file := filepath.Join(t.TempDir(), "queue.json")
	store, e := LoadStore(file)
	if e != nil {
		t.Fatal(e)
	}
	mustRegister(t, store, "home")
	if _, e := store.Dequeue("home"); e != nil {
		t.Fatal(e)
	}
	type msg struct {
		Text      string
		Chat      int64 `json:"chat_id"`
		Protected bool  `json:"protect_content"`
	}
	messages := make(chan msg, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m msg
		if e := json.NewDecoder(r.Body).Decode(&m); e != nil {
			t.Error(e)
		}
		messages <- m
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	defer srv.Close()
	b := TelegramBot{Store: store, AllowedChats: map[int64]bool{7: true}, Token: "fake", APIBase: srv.URL, ResultTimeout: 2 * time.Second}
	seen := answerCommands(t, store, "home", []Result{{Output: "ok"}, {Output: "ok"}, {Output: "verified"}, {Output: "ok"}})
	command := func(args ...string) string { return b.mcpExecute(t.Context(), 7, "home", args) }
	if command("https", "router.test") != "ok" || command("rotate") != "ok" {
		t.Fatal("setup failed")
	}
	<-seen
	rot := <-seen
	if rot.Action != ActionMCP || len(rot.Args) != 2 || rot.Args[0] != "token" || len(rot.Args[1]) != 64 {
		t.Fatal("unexpected action")
	}
	if len(messages) != 0 {
		t.Fatal("token sent without request")
	}
	if !strings.Contains(command("connect"), "отправлены") {
		t.Fatal("connect failed")
	}
	m := <-messages
	before, after, ok := strings.Cut(m.Text, "Bearer-токен\n<pre>")
	key := strings.TrimSuffix(after, "</pre>")
	if !ok || mcpstate.Hash(key) != rot.Args[1] || strings.Contains(before, key) || !m.Protected || m.Chat != 7 {
		t.Fatal("unsafe message")
	}
	for _, item := range []string{"https://router.test/mcp", "codex mcp add", "claude mcp add-json", "mcpServers", "servers", "Streamable HTTP"} {
		if !strings.Contains(before, item) {
			t.Error(item)
		}
	}
	q, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(q), key) {
		t.Fatal("raw token in queue or missing queue")
	}
	if command("revoke") != "ok" || strings.Contains(command("connect"), "отправлены") || len(messages) != 0 {
		t.Fatal("revocation failed")
	}
}
