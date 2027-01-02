package botcontrol

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
)

func transportRouter(t *testing.T, rc string) {
	t.Helper()
	t.Setenv("PATH", t.TempDir()) // never execute a real ndmc
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rci/show/version":
			_, _ = w.Write([]byte(`{"title":"5.2.1"}`))
		case "/rci/show/running-config":
			_ = json.NewEncoder(w).Encode(map[string]string{"message": rc})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() { _, _ = keenetic.UseRCI("", ""); srv.Close() })
	if _, err := keenetic.UseRCI(srv.URL, ""); err != nil {
		t.Fatal(err)
	}
}

func TestPortsInboundButtons(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second}
	buttons := buttonData(portsTransportScreenKB("r1"))
	if !buttons["act:wg_on:r1"] || !buttons["act:wg_off:r1"] || callbackAction("wg_off") != ActionWGTransportOff || ActionWGTransportOff == "wg_off" {
		t.Fatal("missing protected WG controls")
	}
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
	transportRouter(t, "interface Bridge0\n    up\n")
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
	transportRouter(t, "interface Bridge0\n    up\n")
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
	transportRouter(t, "interface Bridge0\n    up\n")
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

func TestRouterHandler_TransportDependencyGuard(t *testing.T) {
	transportRouter(t, "interface Proxy2\n    proxy upstream 127.0.0.1 1081\n    up\ninterface Wireguard4\n    description keenetic-xray-wg\n    up\nip policy Policy1\n    permit global Wireguard4 order 0\n")
	cfg := config.Default()
	cfg.WGTransport.Enabled = true
	cfg.WGTransport.Iface = "Wireguard4"
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	for _, tc := range []struct {
		cmd  Command
		want string
	}{
		{Command{Action: ActionSetInbound, Args: []string{"socks5", "off"}}, "Proxy0"},
		{Command{Action: ActionSetInbound, Args: []string{"http", "off"}}, "Proxy2"},
		{Command{Action: ActionWGTransportOff}, "политике"},
		{Command{Action: "wg_off"}, "политике"},
	} {
		if _, err := h.Handle(t.Context(), tc.cmd); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: %v", tc.cmd, err)
		}
		if _, err := os.Stat(h.ConfigPath); !os.IsNotExist(err) || !cfg.WGTransport.Enabled || cfg.Failover.SOCKSDisabled || cfg.Failover.HTTPDisabled {
			t.Fatal("blocked command changed configuration")
		}
	}
}

func TestRouterHandler_Proxy0MoveGuard(t *testing.T) {
	for _, tc := range []struct{ name, rc, want string }{
		{"default list", "interface Proxy0\n    up\n", "work"},
		{"policy", "interface Proxy0\n    up\nip policy Policy1\n    permit global Proxy0 order 0\n", "политике"},
		{"unknown", "", "отменено"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transportRouter(t, tc.rc)
			cfg := config.Default()
			cfg.Proxy0.Enabled, cfg.Proxy0.Interface = true, ""
			if tc.name == "default list" {
				cfg.Routing.Lists = []config.RouteList{{Name: "work", Entries: []string{"example.org"}}}
			}
			h := RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}
			before := cfg.Proxy0
			for _, action := range []string{ActionProxy0Move, ActionProxy0Config} {
				_, err := h.Handle(t.Context(), Command{Action: action, Args: []string{"http", "Proxy1"}})
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%s: %v", action, err)
				}
				if _, err := os.Stat(h.ConfigPath); !os.IsNotExist(err) || cfg.Proxy0 != before {
					t.Fatal("blocked move changed the config")
				}
			}
		})
	}
}

func TestRouterHandler_OrphanTransport(t *testing.T) {
	for _, tc := range []struct{ action, iface, marker string }{
		{ActionTunTransportOff, "OpkgTun3", keenetic.TunIfaceMarker},
		{ActionWGTransportOff, "Wireguard3", keenetic.WGIfaceMarker},
	} {
		t.Run(tc.action, func(t *testing.T) {
			transportRouter(t, "interface "+tc.iface+"\n    description "+tc.marker+"\n")
			cfg := config.Default()
			cfg.Routing.Lists = []config.RouteList{{Name: "work", Interface: tc.iface, Entries: []string{"example.org"}}}
			h := RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}
			if _, err := h.Handle(t.Context(), Command{Action: tc.action}); err == nil || !strings.Contains(err.Error(), "work") {
				t.Fatalf("orphaned interface in use: %v", err)
			}
			if _, err := os.Stat(h.ConfigPath); !os.IsNotExist(err) {
				t.Fatal("orphan check rewrote config")
			}
		})
	}
}

func TestTransportAnswer(t *testing.T) {
	raw := &Result{Err: "unknown action \"wg_off_checked\""}
	for _, action := range []string{ActionSetInbound, ActionProxy0Off, ActionProxy0Move, ActionWGTransportOff, ActionTunTransportOff} {
		cmd := sentCommand{action: action}
		if got := transportAnswer(cmd, raw); got == raw || !strings.Contains(got.Err, "Обновите агент") || strings.Contains(got.Err, "unknown action") {
			t.Errorf("%s: %v", action, got)
		}
		refused := &Result{Err: "используется списком"}
		if transportAnswer(cmd, refused) != refused {
			t.Fatal("changed the router's refusal")
		}
	}
	if transportAnswer(sentCommand{action: ActionStatus}, raw) != raw || !strings.Contains(raw.Err, "unknown action") {
		t.Fatal("unrelated result changed")
	}
}

func TestRouterHandler_UnreadableConfigProtectsTransports(t *testing.T) {
	availableRouter(t) // returns no running-config
	cfg := config.Default()
	cfg.WGTransport.Enabled = true
	cfg.WGTransport.Iface = "Wireguard0"
	cfg.TunTransport.Enabled = true
	cfg.TunTransport.Iface = "OpkgTun0"
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	for _, cmd := range []Command{
		{Action: ActionSetInbound, Args: []string{"http", "off"}},
		{Action: ActionWGTransportOff}, {Action: ActionTunTransportOff}, {Action: ActionProxy0Off},
		{Action: "wg_off"}, {Action: "tun_off"}, {Action: "proxy0_off"},
	} {
		if _, err := h.Handle(t.Context(), cmd); err == nil || !strings.Contains(err.Error(), "отменено") {
			t.Fatalf("%v: %v", cmd, err)
		}
		if _, err := os.Stat(h.ConfigPath); !os.IsNotExist(err) || !cfg.WGTransport.Enabled || !cfg.TunTransport.Enabled || !cfg.Proxy0.Enabled || cfg.Failover.HTTPDisabled {
			t.Fatal("blocked command changed configuration")
		}
	}
}
