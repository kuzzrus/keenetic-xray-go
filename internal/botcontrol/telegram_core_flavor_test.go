package botcontrol

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// The screen offers what the program on the router can do: an older one has
// neither the superlite build nor a way to stay on the previous version, and its
// "stable" is not the version this bot would name.
func TestCoreScreen_OffersWhatTheRouterCanTake(t *testing.T) {
	always := []string{"corefull:r1", "corelite:r1", "corestable:r1", "coreup:r1", "router:r1"}
	for _, tc := range []struct {
		name, agent string
		buttons     []string
		stable      string
		says        []string
		not         []string
	}{
		{"never heard from", "", append([]string{"coreprev:r1", "coresuper:r1"}, always...), "✅ Стабильное " + xraycore.DefaultTag,
			[]string{"Облегчённое", "Супер-лёгкое", "WG-транспорт на нём работает.", xraycore.PreviousTag}, []string{"обновите программу"}},
		{"the first that knows", coreChoiceAgent, append([]string{"coreprev:r1", "coresuper:r1"}, always...), "✅ Стабильное " + xraycore.DefaultTag,
			[]string{"Облегчённое", "Супер-лёгкое", "WG-транспорт на нём работает с keenetic-xray " + superliteWGAgent, xraycore.PreviousTag}, nil},
		{"the first with the WireGuard transport on superlite", superliteWGAgent, append([]string{"coreprev:r1", "coresuper:r1"}, always...), "✅ Стабильное " + xraycore.DefaultTag,
			[]string{"WG-транспорт на нём работает."}, []string{"обновите программу"}},
		{"an older one", "v0.32.126", always, "✅ Стабильное",
			[]string{"Облегчённое", "v0.32.126", "обновите программу"}, []string{"🎈", xraycore.PreviousTag}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := map[string]string{}
			for _, row := range coreScreenKB("r1", "", tc.agent).InlineKeyboard {
				for _, b := range row {
					got[b.CallbackData] = b.Text
				}
			}
			slices.Sort(tc.buttons)
			if have := slices.Sorted(maps.Keys(got)); !slices.Equal(have, tc.buttons) {
				t.Errorf("buttons = %q, want %q", have, tc.buttons)
			}
			if got["corestable:r1"] != tc.stable {
				t.Errorf("the stable button says %q, want %q", got["corestable:r1"], tc.stable)
			}
			text := coreScreenText("r1", "", tc.agent)
			for _, want := range tc.says {
				if !strings.Contains(text, want) {
					t.Errorf("the text lacks %q:\n%s", want, text)
				}
			}
			for _, bad := range tc.not {
				if strings.Contains(text, bad) {
					t.Errorf("the text must not say %q:\n%s", bad, text)
				}
			}
		})
	}
}

// Every callback the core screen emits has to fit Telegram's 64-byte limit
// even for a long router name, or the button silently does nothing.
func TestCoreScreen_CallbacksFitTelegramsLimit(t *testing.T) {
	id := strings.Repeat("r", 40)
	for _, row := range coreScreenKB(id, "v26.12.0", "").InlineKeyboard {
		for _, b := range row {
			if len(b.CallbackData) > 64 {
				t.Errorf("callback %q is %d bytes, Telegram allows 64", b.CallbackData, len(b.CallbackData))
			}
		}
	}
}

func TestTelegramBot_CoreScreen_FlavorButtonsEnqueueUpdateCore(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "r1")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL, ResultTimeout: 2 * time.Second}
	runBotInBackground(t, bot)

	fake.push(1, "/menu")
	fake.waitForReply(t, 3*time.Second)
	msgID := fake.lastSent(t).MessageID

	fake.pushCallback(1, msgID, "corem:r1")
	fake.waitForEditContaining(t, 3*time.Second, "Облегчённое")

	for _, tc := range []struct{ data, word string }{
		{"corelite:r1", "lite"},
		{"coresuper:r1", "superlite"},
		{"corefull:r1", "full"},
		{"coreprev:r1", xraycore.PreviousTag},
	} {
		fake.pushCallback(1, msgID, tc.data)
		deadline := time.Now().Add(3 * time.Second)
		var got *Command
		for time.Now().Before(deadline) && got == nil {
			if cmd, _ := store.Dequeue("r1"); cmd != nil {
				got = cmd
				_ = store.RecordResult("r1", Result{CommandID: cmd.ID, Output: "xray-core обновлён"})
			} else {
				time.Sleep(20 * time.Millisecond)
			}
		}
		if got == nil {
			t.Fatalf("%s: nothing was enqueued", tc.data)
		}
		if got.Action != ActionUpdateCore || len(got.Args) != 1 || got.Args[0] != tc.word {
			t.Errorf("%s dequeued %q %v, want update_core [%s]", tc.data, got.Action, got.Args, tc.word)
		}
	}
}
