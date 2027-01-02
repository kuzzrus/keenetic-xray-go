package botcontrol

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

func TestPortsInboundButtons(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second}
	buttons := buttonData(portsTransportScreenKB("r1"))
	for _, proto := range []string{"socks5", "http"} {
		for _, state := range []string{"on", "off"} {
			data := "ptin:r1:" + proto + ":" + state
			if !buttons[data] {
				t.Fatalf("missing %s", data)
			}
			bot.handleCallback(t.Context(), tgCallbackQuery{ID: data, Message: &tgMessage{MessageID: 1, Chat: tgChat{ID: 1}}, Data: data})
			cmd, err := store.Dequeue("r1")
			if err != nil || cmd == nil || cmd.Action != ActionSetInbound || strings.Join(cmd.Args, " ") != proto+" "+state {
				t.Fatalf("%s produced %+v, %v", data, cmd, err)
			}
			store.RecordResult("r1", Result{CommandID: cmd.ID, Output: data})
			fake.waitForEditContaining(t, 3*time.Second, data)
		}
	}
}

func TestRouterHandler_SetInbound(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.Proxy0.Protocol = "http"
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "config.json")}
	set := func(args ...string) (string, error) {
		return h.Handle(ctx, Command{Action: ActionSetInbound, Args: args})
	}
	for _, args := range [][]string{nil, {"http", "off"}, {"socks5", "toggle"}, {"smtp", "on"}, {"http", "on", "off"}} {
		if _, err := set(args...); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	for range 2 {
		if out, err := set("socks5", "off"); err != nil || !strings.Contains(out, "SOCKS5 выкл") {
			t.Fatalf("off: %q, %v", out, err)
		}
	}
	if _, err := h.Handle(ctx, Command{Action: ActionProxy0Config, Args: []string{"socks5", ""}}); err == nil || cfg.Proxy0.Protocol != "http" {
		t.Fatal("proxy could be pointed at the disabled inbound")
	}
	if _, err := h.Handle(ctx, Command{Action: ActionSetPorts, Args: []string{"2080", "2081"}}); err != nil {
		t.Fatal(err)
	}
	saved, err := config.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	f := saved.Failover
	if !f.SOCKSDisabled || f.SOCKSPort != 2080 || f.LocalProxy().String() != "http://127.0.0.1:2081" {
		t.Fatalf("saved %+v", f)
	}
	if out := h.proxy0Show(ctx); !strings.Contains(out, "SOCKS5 выкл (:2080)") || !strings.Contains(out, "HTTP вкл (:2081)") {
		t.Fatal(out)
	}
	if _, err := set("socks5", "on"); err != nil || cfg.Failover.SOCKSInbound() != 2080 {
		t.Fatalf("restore: %v", err)
	}
}

func TestRouterHandler_InboundGuards(t *testing.T) {
	cfg := config.Default()
	cfg.Proxy0.Enabled = false
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "config.json")}
	if _, err := h.setInbound(t.Context(), []string{"http", "off"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.setInbound(t.Context(), []string{"socks5", "off"}); err == nil || cfg.Failover.SOCKSDisabled {
		t.Fatal("disabled both")
	}
	h.ConfigPath = t.TempDir() // not a writable config file
	if _, err := h.setInbound(t.Context(), []string{"http", "on"}); err == nil || !cfg.Failover.HTTPDisabled {
		t.Fatal("failed save changed the state")
	}
}

func TestRouterHandler_LiveInboundStatus(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "primary.invalid")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 0
	cfg.Proxy0.Protocol = "http"
	h := &RouterHandler{Daemon: newTestDaemon(t), Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json"), OptPath: t.TempDir()}
	out, err := h.Handle(t.Context(), Command{Action: ActionSetInbound, Args: []string{"socks5", "off"}})
	if err != nil || strings.Contains(out, "перезапустите") {
		t.Fatalf("live reload: %s %v", out, err)
	}
	out, err = h.Handle(t.Context(), Command{Action: ActionStatus})
	if err != nil || !strings.Contains(out, "socks5 выкл") || strings.Contains(out, "НЕ слушает :1080") {
		t.Fatalf("status: %s %v", out, err)
	}
}
