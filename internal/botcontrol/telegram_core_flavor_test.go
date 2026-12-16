package botcontrol

import (
	"strings"
	"testing"
	"time"
)

func TestCoreScreen_OffersTheFlavorChoice(t *testing.T) {
	text := coreScreenText("r1", "")
	for _, want := range []string{"Облегчённое", "флеш"} {
		if !strings.Contains(text, want) {
			t.Errorf("the core screen text lacks %q:\n%s", want, text)
		}
	}

	var lite, full, back bool
	for _, row := range coreScreenKB("r1", "").InlineKeyboard {
		for _, b := range row {
			switch b.CallbackData {
			case "corelite:r1":
				lite = true
			case "corefull:r1":
				full = true
			case "router:r1":
				back = true
			}
		}
	}
	if !lite || !full || !back {
		t.Errorf("keyboard: lite=%v full=%v back=%v, want all three", lite, full, back)
	}
}

// Every callback the core screen emits has to fit Telegram's 64-byte limit
// even for a long router name, or the button silently does nothing.
func TestCoreScreen_CallbacksFitTelegramsLimit(t *testing.T) {
	id := strings.Repeat("r", 40)
	for _, row := range coreScreenKB(id, "v26.12.0").InlineKeyboard {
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
		{"corefull:r1", "full"},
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
