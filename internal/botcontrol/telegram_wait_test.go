package botcontrol

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func waitBot(t *testing.T, timeout time.Duration) (*TelegramBot, *fakeTelegram, *Store) {
	t.Helper()
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "home")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true, 2: true}, Store: store, APIBase: srv.URL, ResultTimeout: timeout}
	runBotInBackground(t, b)
	return b, fake, store
}

// fetch is the router polling until it gets a command.
func fetch(t *testing.T, store *Store, want string) *Command {
	t.Helper()
	for range 300 {
		if cmd, _ := store.Dequeue("home"); cmd != nil {
			if cmd.Action != want {
				t.Fatalf("the router fetched %s, want %s", cmd.Action, want)
			}
			return cmd
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s for the router", want)
	return nil
}

// A change is reported even if the operator has gone to another screen, and that
// screen stays.
func TestAwait_OperatorHasLeft(t *testing.T) {
	_, fake, store := waitBot(t, 5*time.Second)
	polls(t, store, "home")
	fake.pushCallback(1, 7, "act:restart:home")
	cmd := fetch(t, store, ActionDaemonRestart)
	fake.pushCallback(1, 7, "help")
	fake.waitForText(t, 1, 7, "/add_router")
	store.RecordResult("home", Result{CommandID: cmd.ID, Err: "init script failed"})
	if got := waitSent(t, fake, 5*time.Second, "init script failed"); !strings.Contains(got, "home") || !strings.Contains(got, ActionDaemonRestart) {
		t.Errorf("the message does not say what it is about: %s", got)
	}
	time.Sleep(100 * time.Millisecond)
	if e := fake.shows(1, 7); !strings.Contains(e.Text, "/add_router") {
		t.Errorf("the screen the operator is on was replaced:\n%s", e.Text)
	}
}

// The router needs longer than the screen, or the reply, waits.
func TestAwait_LateAnswer(t *testing.T) {
	for name, press := range map[string]func(*fakeTelegram){
		"button": func(f *fakeTelegram) { f.pushCallback(1, 7, "act:restart:home") },
		"text":   func(f *fakeTelegram) { f.push(1, "/restart home") },
	} {
		t.Run(name, func(t *testing.T) {
			_, fake, store := waitBot(t, 100*time.Millisecond)
			polls(t, store, "home")
			press(fake)
			cmd := fetch(t, store, ActionDaemonRestart)
			if name == "button" {
				fake.waitForEditContaining(t, 5*time.Second, "ещё не ответил")
			} else {
				waitSent(t, fake, 5*time.Second, "Ответ пришлю сюда")
			}
			store.RecordResult("home", Result{CommandID: cmd.ID, Output: "restarted at last"})
			waitSent(t, fake, 5*time.Second, "restarted at last")
		})
	}
}

// Nobody is there to read the answer to a question when the router is back.
func TestAwait_QuestionsAreNotLeftWaiting(t *testing.T) {
	_, fake, store := waitBot(t, 50*time.Millisecond)
	pending := func() int { return store.Routers()[0].Pending }
	fake.push(1, "/doctor home")
	waitSent(t, fake, 5*time.Second, "офлайн")
	fake.pushCallback(1, 7, "act:status:home")
	fake.waitForText(t, 1, 7, "офлайн")
	if pending() != 0 {
		t.Error("a question waits for a router that is away")
	}
	polls(t, store, "home")
	fake.push(1, "/doctor home")
	waitSent(t, fake, 5*time.Second, "не ответил")
	if pending() != 0 {
		t.Error("a question that got no answer in time is still queued")
	}
	fake.push(1, "/restart home")
	waitSent(t, fake, 5*time.Second, "Ответ пришлю сюда")
	if pending() != 1 {
		t.Error("a change must stay queued")
	}
}

// A command that waits for its router holds up neither the buttons nor another
// chat; the messages of one chat keep their order.
func TestInTurn(t *testing.T) {
	_, fake, store := waitBot(t, 30*time.Second)
	polls(t, store, "home")
	fake.push(1, "/restart home")
	fake.push(1, "/rename home Second")
	fake.push(2, "/help")
	fake.pushCallback(1, 7, "help")
	fake.waitForText(t, 1, 7, "/add_router")
	waitSent(t, fake, 5*time.Second, "/add_router")
	if got := fake.sentTo(1); len(got) != 0 {
		t.Fatalf("sent %+v before the router has answered", got)
	}
	cmd := fetch(t, store, ActionDaemonRestart)
	store.RecordResult("home", Result{CommandID: cmd.ID, Output: "first"})
	waitSent(t, fake, 5*time.Second, "Second")
	if got := fake.sentTo(1); len(got) != 2 || !strings.Contains(got[0].Text, "first") {
		t.Errorf("sent %+v, want the answers in order", got)
	}
}

func TestRCIToken_BeginsWithASlash(t *testing.T) {
	_, fake, store := waitBot(t, 50*time.Millisecond)
	fake.pushCallback(1, 7, "rcitok:home")
	waitSent(t, fake, 5*time.Second, "Токен RCI")
	const token = "/made+up/token/0123456789"
	fake.pushMessage(1, 55, token)
	waitSent(t, fake, 5*time.Second, "в очереди")
	if !slices.Contains(fake.deletedIDs(), 55) {
		t.Error("the message with the token is still in the chat")
	}
	if cmd := fetch(t, store, ActionRCIToken); cmd.Args[0] != token {
		t.Errorf("args = %q", cmd.Args)
	}
	for text, want := range map[string]bool{"/cancel": true, "/set_backup_source": true, "/set_backup_source home x": true, "/menu@some_long_bot_name": true, token: false, "made-up-token-0123": false, "": false} {
		if got := isCommandLine(text); got != want {
			t.Errorf("isCommandLine(%q) = %v", text, got)
		}
	}
}

func TestNames_DashIsTheID(t *testing.T) {
	_, fake, store := waitBot(t, time.Second)
	fake.push(1, "/rename home Дом")
	waitSent(t, fake, 5*time.Second, "теперь: Дом")
	fake.pushCallback(1, 7, "rename:home")
	waitSent(t, fake, 5*time.Second, "Новое имя")
	fake.push(1, "-")
	waitSent(t, fake, 5*time.Second, "теперь: home")
	if got := store.NameFor("home"); got != "home" {
		t.Errorf("name = %q", got)
	}
}

// While messages wait for a slow command, a button opens another dialog. They
// still answer the one they were written for.
func TestInTurn_DialogOfAWaitingMessage(t *testing.T) {
	_, fake, store := waitBot(t, 30*time.Second)
	mustRegister(t, store, "dacha")
	polls(t, store, "home")
	fake.push(1, "/restart home")
	cmd := fetch(t, store, ActionDaemonRestart)
	const token = "made-up-token-0123456789"
	fake.pushCallback(1, 7, "rcitok:home")
	waitSent(t, fake, 5*time.Second, "Токен RCI")
	fake.pushMessage(1, 55, token)
	fake.pushMessage(1, 56, "not for a dialog")
	fake.pushCallback(1, 7, "rename:dacha")
	waitSent(t, fake, 5*time.Second, "Новое имя для dacha")
	fake.pushMessage(1, 57, "Дача")

	store.RecordResult("home", Result{CommandID: cmd.ID, Output: "restarted"})
	cmd = fetch(t, store, ActionRCIToken)
	if len(cmd.Args) != 1 || cmd.Args[0] != token {
		t.Errorf("args = %q", cmd.Args)
	}
	store.RecordResult("home", Result{CommandID: cmd.ID, Output: "saved"})
	waitSent(t, fake, 5*time.Second, "теперь: Дача")
	if got := store.NameFor("dacha"); got != "Дача" {
		t.Errorf("dacha is called %q", got)
	}
	if got := fake.deletedIDs(); !slices.Equal(got, []int{55}) {
		t.Errorf("deleted %v, want the message with the token alone", got)
	}
}
