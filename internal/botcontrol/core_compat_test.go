package botcontrol

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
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
		needs        string // the agent version the answer asks for, "" when there is none
	}{
		{"an agent that writes the nested form", "agent: v0.32.122 (abc1234)\nproxy0: up", []string{"v26.12.22"}, flatConfigAgent},
		{"any later core as well", "agent: v0.32.122 (abc1234)\n", []string{"v27.1.5"}, flatConfigAgent},
		{"the tag is found next to a flavor", "agent: v0.30.0 (abc1234)\n", []string{"lite", "v26.12.22"}, flatConfigAgent},
		{"the last core that still took it", "agent: v0.32.122 (abc1234)\n", []string{"v26.11.9"}, ""},
		{"the first agent that writes the flat form", "agent: v0.32.123 (abc1234)\n", []string{"v26.12.22"}, ""},
		{"its own stable core", "agent: v0.32.122 (abc1234)\n", []string{"stable"}, ""},
		{"a reinstall of the pin", "agent: v0.32.122 (abc1234)\n", nil, ""},
		{"a dev build", "agent: dev (none)\n", []string{"v26.12.22", "superlite"}, ""},
		{"never heard from", "", []string{"v26.12.22", "superlite"}, ""},
		{"an agent that does not know superlite", "agent: v0.32.126 (abc1234)\n", []string{"superlite"}, coreChoiceAgent},
		{"with a tag it does know", "agent: v0.32.126 (abc1234)\n", []string{"v26.12.22", "superlite"}, coreChoiceAgent},
		{"the other flavors are older", "agent: v0.32.126 (abc1234)\n", []string{"lite"}, ""},
		{"the first agent that does", "agent: v0.32.127 (abc1234)\n", []string{"superlite"}, ""},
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
			if (why != "") != (c.needs != "") || !strings.Contains(why, c.needs) {
				t.Errorf("answer = %q, want one that asks for %q", why, c.needs)
			}
		})
	}
	if why := bot.agentTooOldForCore("nobody", []string{"v26.12.22"}); why != "" {
		t.Errorf("an unknown router is not this check's business, got %q", why)
	}
}

// Every way to ask for a core -- a button, maybe of a screen drawn before the
// router reported in, and /update_core -- has to stop before anything is queued.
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
	fake.pushCallback(1, fake.lastSent(t).MessageID, "coresuper:r1")
	fake.waitForEditContaining(t, 3*time.Second, "супер-лёгкое ядро знает только keenetic-xray "+coreChoiceAgent)

	for _, args := range []string{"v26.12.22 lite", "superlite"} {
		if got := bot.dispatch(context.Background(), "/update_core r1 "+args); !strings.Contains(got, "Сначала обновите программу") {
			t.Errorf("/update_core %s answered %q", args, got)
		}
	}
	if cmd, _ := store.Dequeue("r1"); cmd != nil {
		t.Errorf("queued %q %v anyway", cmd.Action, cmd.Args)
	}
}

// Asked for by name, superlite is refused where it cannot serve, before anything
// is downloaded or stored: "lite instead" would not be what was asked for.
func TestUpdateCore_SuperliteThatCannotServeIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  func(*config.Config)
		args []string
		says string
	}{
		{"a profile it cannot carry", func(c *config.Config) {
			c.Profiles = []config.Profile{{Remark: "дом", UUID: "a", Address: "x.example", Port: 443, Encryption: "none", Network: "grpc", Security: "tls", SNI: "x.example"}}
			c.PrimaryIndex = 0
		}, []string{"superlite"}, "«дом»"},
		{"a pin from before it", func(c *config.Config) { c.XrayCoreTag = "v26.11.9" }, []string{"superlite"}, xraycore.SuperliteSince},
		{"a tag from before it", func(*config.Config) {}, []string{"superlite", "v26.11.9"}, xraycore.SuperliteSince},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, got, _ := updateCoreHandler(t, "vendored")
			tc.cfg(h.Config)
			before := h.Config.XrayCoreTag
			_, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: tc.args})
			if err == nil || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "Подойдёт облегчённое") {
				t.Errorf("err = %v, want one with %q and what to take instead", err, tc.says)
			}
			if got.Flavor != "" || got.Tag != "" {
				t.Errorf("fetched %+v anyway", *got)
			}
			if h.Config.XrayCoreFlavor != "" || h.Config.XrayCoreTag != before {
				t.Errorf("stored flavor %q, tag %q", h.Config.XrayCoreFlavor, h.Config.XrayCoreTag)
			}
		})
	}

	h, got, _ := updateCoreHandler(t, "vendored")
	h.Config.XrayCoreTag = "v26.11.9"
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"stable", "superlite"}}); err != nil {
		t.Fatal(err)
	}
	if got.Flavor != xraycore.FlavorSuperlite || h.Config.XrayCoreFlavor != xraycore.FlavorSuperlite || h.Config.XrayCoreTag != "" {
		t.Errorf("fetched %q, stored flavor %q and tag %q, want superlite of the default", got.Flavor, h.Config.XrayCoreFlavor, h.Config.XrayCoreTag)
	}
}

// A superlite core that nobody pinned gives way too: "auto" on such a router
// means whatever runs it.
func TestUpdateCore_AnUnpinnedSuperliteGivesWayToLite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script for a core")
	}
	for _, tc := range []struct{ network, want string }{{"ws", xraycore.FlavorLite}, {"tcp", ""}} {
		h, got, _ := updateCoreHandler(t, "vendored")
		h.Config.Profiles = []config.Profile{{Remark: "дом", UUID: "a", Address: "x.example", Port: 443, Encryption: "none", Network: tc.network, Security: "none"}}
		h.Config.PrimaryIndex = 0
		core := "#!/bin/sh\necho 'Xray 26.12.22 (Xray, Penetrates Everything.) superlite-676eaf6.2 (go1.27.5 linux/arm64)'\n"
		if err := os.WriteFile(h.XrayBinary, []byte(core), 0o755); err != nil {
			t.Fatal(err)
		}
		out, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"auto"}})
		if err != nil {
			t.Fatal(err)
		}
		if got.Flavor != tc.want || strings.Contains(out, "Вместо супер-лёгкого") != (tc.want != "") {
			t.Errorf("%s: fetched flavor %q, want %q; answer %q", tc.network, got.Flavor, tc.want, out)
		}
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
		{"the WireGuard transport", func(c *config.Config) { c.WGTransport.Enabled = true }, nil, "superlite", ""},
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

var tooBig = &xraycore.FlashTightError{Dir: "/opt/sbin", Free: 7 << 20, Need: 13 << 20, TooBig: true}

func TestSmallerFlavors(t *testing.T) {
	for _, tc := range []struct {
		network, tag string
		want         []string
	}{
		{"tcp", "", []string{"lite", "superlite"}},
		{"tcp", "v26.11.9", []string{"lite"}}, // from before superlite
		{"ws", "", []string{"lite"}},          // what superlite has no code for
	} {
		cfg := config.Default()
		cfg.Profiles = []config.Profile{{Remark: "дом", UUID: "a", Address: "x.example", Port: 443, Encryption: "none", Network: tc.network, Security: "none"}}
		cfg.PrimaryIndex = 0
		if got := SmallerFlavors(cfg, tc.tag); !slices.Equal(got, tc.want) {
			t.Errorf("SmallerFlavors(%s, %q) = %v, want %v", tc.network, tc.tag, got, tc.want)
		}
	}
}

// The repair of a router whose flash is too small for the full core puts there
// the biggest that fits, and says so.
func TestEnsureCore_SaysWhatItTookInstead(t *testing.T) {
	h, _, _ := updateCoreHandler(t, "vendored")
	h.ensureCoreFn = func(_ context.Context, o xraycore.Options) (string, error) {
		if o.Flavor != "" || !slices.Equal(o.Smaller, []string{"lite", "superlite"}) {
			t.Errorf("asked for flavor %q or %v", o.Flavor, o.Smaller)
		}
		for _, f := range o.Smaller {
			o.Instead(f, tooBig)
		}
		return "vendored", nil
	}
	out, err := h.Handle(context.Background(), Command{Action: ActionEnsureCore})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"полное ядро не поместится (с запасом нужно 13.0 МБ, а на /opt/sbin найдётся 7.0), вместо него — облегчённое",
		"облегчённое ядро не поместится", "вместо него — супер-лёгкое",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the answer lacks %q:\n%s", want, out)
		}
	}
}

// A core that will not fit is refused in plain words, and the daemon is not
// stopped for it.
func TestCore_OneThatDoesNotFitIsRefused(t *testing.T) {
	for _, cmd := range []Command{
		{Action: ActionUpdateCore, Args: []string{"full"}},
		{Action: ActionEnsureCore},
	} {
		var scripts []string
		h, cfgPath := tightHandler(t, tooBig, &scripts)
		_, err := h.Handle(context.Background(), cmd)
		if err == nil || !strings.Contains(err.Error(), "не поместится") || !strings.Contains(err.Error(), "13.0 МБ") {
			t.Errorf("%s: err = %v, want the refusal with what it needs", cmd.Action, err)
		}
		if len(scripts) != 0 {
			t.Errorf("%s: the daemon would be stopped for nothing: %v", cmd.Action, scripts)
		}
		if _, err := os.Stat(cfgPath); err == nil || h.Config.XrayCoreFlavor != "" {
			t.Errorf("%s: the choice was stored", cmd.Action)
		}
	}
}

// A core that starts and is killed at once has to be told from a broken one: the
// router is short of memory, and that can be helped.
func TestCore_OneThatWasKilledForMemoryIsExplained(t *testing.T) {
	for free, want := range map[int64]string{
		21 << 20: "не хватило оперативной памяти его запустить (свободно 21 МБ). Перезагрузите",
		0:        "не хватило оперативной памяти его запустить. Перезагрузите",
	} {
		h, _ := tightHandler(t, nil, new([]string))
		h.ensureCoreFn = func(context.Context, xraycore.Options) (string, error) {
			return "", &xraycore.NoMemoryError{Core: "xray-v26.12.22-linux-mipsle", Free: free, Err: errors.New("signal: segmentation fault")}
		}
		for _, cmd := range []Command{{Action: ActionUpdateCore, Args: []string{"lite"}}, {Action: ActionEnsureCore}} {
			_, err := h.Handle(context.Background(), cmd)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %v, want %q", cmd.Action, err, want)
			}
		}
	}
}
