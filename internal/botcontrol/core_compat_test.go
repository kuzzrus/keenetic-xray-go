package botcontrol

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

func TestAgentTooOldForCore(t *testing.T) {
	store := newBotStore(t)
	bot := &TelegramBot{Store: store}
	for i, c := range []struct {
		name, status string
		args         []string
		blocked      bool
	}{
		{"an agent that writes the nested form", "agent: v0.32.122 (abc1234)\nproxy0: up", []string{"v26.12.22"}, true},
		{"any later core as well", "agent: v0.32.122 (abc1234)\n", []string{"v27.1.5"}, true},
		{"the tag is found next to a flavor", "agent: v0.30.0 (abc1234)\n", []string{"lite", "v26.12.22"}, true},
		{"the last core that still took it", "agent: v0.32.122 (abc1234)\n", []string{"v26.11.9"}, false},
		{"the first agent that writes the flat form", "agent: v0.32.123 (abc1234)\n", []string{"v26.12.22"}, false},
		{"its own stable core", "agent: v0.32.122 (abc1234)\n", []string{"stable"}, false},
		{"a reinstall of the pin", "agent: v0.32.122 (abc1234)\n", nil, false},
		{"a dev build", "agent: dev (none)\n", []string{"v26.12.22"}, false},
		{"never heard from", "", []string{"v26.12.22"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := fmt.Sprintf("r%d", i)
			mustRegister(t, store, id)
			if c.status != "" {
				if err := store.SetStatus(id, c.status); err != nil {
					t.Fatal(err)
				}
			}
			why := bot.agentTooOldForCore(id, c.args)
			if (why != "") != c.blocked {
				t.Errorf("answer = %q, want blocked=%v", why, c.blocked)
			}
		})
	}
	if why := bot.agentTooOldForCore("nobody", []string{"v26.12.22"}); why != "" {
		t.Errorf("an unknown router is not this check's business, got %q", why)
	}
}

// Both ways to send a core tag -- the button and /update_core -- have to stop
// before anything is queued.
func TestTelegramBot_AnOldAgentIsNotSentOntoAFlatOnlyCore(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	if err := store.SetStatus("r1", "agent: v0.32.122 (abc1234)\n"); err != nil {
		t.Fatal(err)
	}
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second}
	runBotInBackground(t, bot)

	fake.push(1, "/menu")
	fake.waitForReply(t, 3*time.Second)
	fake.pushCallback(1, fake.lastSent(t).MessageID, "corepre:r1:v26.12.22")
	if edit := fake.waitForEditContaining(t, 3*time.Second, "Сначала обновите программу"); !strings.Contains(edit, "v0.32.123") {
		t.Errorf("the answer does not say which version is needed:\n%s", edit)
	}

	if got := bot.dispatch(context.Background(), "/update_core r1 v26.12.22 lite"); !strings.Contains(got, "Сначала обновите программу") {
		t.Errorf("/update_core answered %q", got)
	}
	if cmd, _ := store.Dequeue("r1"); cmd != nil {
		t.Errorf("queued %q %v anyway", cmd.Action, cmd.Args)
	}
}

func TestUpdateCore_ARefusedCoreIsExplainedAndNotPinned(t *testing.T) {
	cfg := config.Default()
	h := &RouterHandler{Config: cfg, ConfigPath: t.TempDir() + "/config.json", XrayBinary: "/opt/sbin/xray"}
	said := errors.New(`xray -test: exit status 23: "settings.vnext" has been removed`)
	h.ensureCoreFn = func(_ context.Context, o xraycore.Options) (string, error) {
		if o.Accepts == nil {
			t.Error("the download would replace the core without being tried on our config")
		}
		return "", &xraycore.ConfigRefusedError{Core: "xray-v26.12.22-linux-arm64", Err: said}
	}
	_, err := h.updateCore(context.Background(), []string{"v26.12.22"})
	if err == nil || !errors.Is(err, said) {
		t.Fatalf("updateCore error = %v, want what the core said", err)
	}
	for _, want := range []string{"xray-v26.12.22-linux-arm64", "прежнее ядро на месте", "settings.vnext"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message lacks %q: %v", want, err)
		}
	}
	if cfg.XrayCoreTag != "" {
		t.Errorf("the refused core was pinned: %q", cfg.XrayCoreTag)
	}
}

// A router that prefers superlite where that build cannot serve is given lite,
// with the reason, and keeps its preference.
func TestCore_AStoredSuperliteGivesWayToLite(t *testing.T) {
	profile := func(network string) func(*config.Config) {
		return func(c *config.Config) {
			c.Profiles = []config.Profile{{Remark: "дом", UUID: "a", Address: "x.example", Port: 443, Encryption: "none", Network: network, Security: "tls", SNI: "x.example"}}
			c.PrimaryIndex = 0
		}
	}
	for _, tc := range []struct {
		name   string
		setup  func(*config.Config)
		args   []string
		flavor string
		says   string
	}{
		{"it can serve", profile("tcp"), nil, "superlite", ""},
		{"a tag from before it", profile("tcp"), []string{"v26.11.9"}, "lite", "v26.11.9 нет"},
		{"a profile it cannot carry", profile("ws"), nil, "lite", "нет WebSocket, а это нужно активному профилю «дом»"},
		{"the WireGuard transport", func(c *config.Config) { c.WGTransport.Enabled = true }, nil, "lite", "нет WG-транспорта"},
		{"the TUN transport", func(c *config.Config) { c.TunTransport.Enabled = true }, nil, "lite", "нет TUN-транспорта"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, got, _ := updateCoreHandler(t, "vendored")
			h.Config.XrayCoreFlavor = xraycore.FlavorSuperlite
			tc.setup(h.Config)
			out, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: tc.args})
			if err != nil {
				t.Fatal(err)
			}
			if got.Flavor != tc.flavor {
				t.Errorf("fetched flavor = %q, want %q", got.Flavor, tc.flavor)
			}
			if !strings.Contains(out, flavorLabel(tc.flavor)) || !strings.Contains(out, tc.says) || (tc.says == "") != !strings.Contains(out, "⚠️") {
				t.Errorf("out = %q, want the %s build named and %q", out, tc.flavor, tc.says)
			}
			if h.Config.XrayCoreFlavor != xraycore.FlavorSuperlite {
				t.Errorf("preference = %q, want it kept", h.Config.XrayCoreFlavor)
			}

			// the repair path takes the same build
			if _, err := h.Handle(context.Background(), Command{Action: ActionEnsureCore}); err != nil {
				t.Fatal(err)
			}
			if got.Flavor != tc.flavor {
				t.Errorf("ensure_core fetched %q, want %q", got.Flavor, tc.flavor)
			}
		})
	}
}
