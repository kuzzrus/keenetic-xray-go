package botcontrol

import (
	"context"
	"strings"
	"testing"
	"time"
)

// botThatStops runs a bot whose Run is ended by stop, which returns once it is.
func botThatStops(t *testing.T, bot *TelegramBot) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = bot.Run(ctx)
		close(done)
	}()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("Run did not return after it was told to stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

// Telegram is told that a message is done with before the message is handled,
// and the command then waits for its router. A server that is told to stop
// while it waits still gives the answer: the router has run the command, and
// nobody would ask it again.
func TestTelegramBot_Stop_AnswersWhatWaitedForARouter(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL,
		ResultTimeout: 10 * time.Second, StopGrace: 10 * time.Second,
	}
	stop := botThatStops(t, bot)

	fake.push(1, "/status router-1")
	var cmd *Command
	for deadline := time.Now().Add(5 * time.Second); cmd == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		cmd, _ = store.Dequeue("router-1")
	}
	if cmd == nil {
		t.Fatal("the command never reached the router's queue")
	}

	// The server is told to stop while the command is with the router, and
	// the router answers a moment later.
	go func() {
		time.Sleep(200 * time.Millisecond)
		store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: "variant: full"})
	}()
	began := time.Now()
	stop()
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("the stop took %s, want it to end as soon as the answer was given", took.Round(time.Millisecond))
	}
	if texts := strings.Join(fake.sentTexts(), "\n"); !strings.Contains(texts, "variant: full") {
		t.Errorf("the answer of a command the router ran was not given:\n%s", texts)
	}
}

// A message that waits its turn behind another is handled as well, not
// dropped: it has been confirmed to Telegram, which will not send it again.
func TestTelegramBot_Stop_HandlesTheMessageThatWaitedItsTurn(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL,
		ResultTimeout: 10 * time.Second, StopGrace: 10 * time.Second,
	}
	stop := botThatStops(t, bot)

	fake.push(1, "/status router-1") // waits for the router
	var cmd *Command
	for deadline := time.Now().Add(5 * time.Second); cmd == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		cmd, _ = store.Dequeue("router-1")
	}
	if cmd == nil {
		t.Fatal("the command never reached the router's queue")
	}
	fake.push(1, "/routers") // waits for the message before it
	time.Sleep(300 * time.Millisecond)
	if texts := strings.Join(fake.sentTexts(), "\n"); strings.Contains(texts, "router-1 —") || strings.Contains(texts, "ещё не подключался") {
		t.Fatalf("the second message was answered out of turn:\n%s", texts)
	}

	go func() {
		time.Sleep(200 * time.Millisecond)
		store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: "variant: full"})
	}()
	stop()
	texts := fake.sentTexts()
	if len(texts) < 2 || !strings.Contains(strings.Join(texts, "\n"), "variant: full") {
		t.Fatalf("answers after the stop: %q, want the router's and the list of routers", texts)
	}
	if last := texts[len(texts)-1]; !strings.Contains(last, "router-1") || strings.Contains(last, "variant: full") {
		t.Errorf("the message that waited its turn was not answered; the last answer is %q", last)
	}
}

// The grace is an end: a router that never answers does not keep the server
// from stopping.
func TestTelegramBot_Stop_DoesNotWaitForEver(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL,
		ResultTimeout: time.Minute, StopGrace: 300 * time.Millisecond,
	}
	stop := botThatStops(t, bot)

	fake.push(1, "/status router-1")
	var cmd *Command // the router takes the command, and is never heard from again
	for deadline := time.Now().Add(5 * time.Second); cmd == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		cmd, _ = store.Dequeue("router-1")
	}
	if cmd == nil {
		t.Fatal("the command never reached the router's queue")
	}
	began := time.Now()
	stop()
	if took := time.Since(began); took < 250*time.Millisecond || took > 10*time.Second {
		t.Errorf("the stop took %s, want the grace of 300ms and not the router's minute", took.Round(time.Millisecond))
	}
}

// With nothing to answer, a stop is at once.
func TestTelegramBot_Stop_AtOnceWhenIdle(t *testing.T) {
	srv, _ := newFakeTelegram(t)
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL, StopGrace: time.Minute}
	stop := botThatStops(t, bot)
	time.Sleep(100 * time.Millisecond)
	began := time.Now()
	stop()
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("an idle bot took %s to stop", took.Round(time.Millisecond))
	}
}

func TestAnswering_Wait(t *testing.T) {
	var a answering
	if left := a.wait(time.Second); left != 0 {
		t.Errorf("nothing began, and %d are left", left)
	}
	a.begin()
	a.begin()
	if left := a.wait(20 * time.Millisecond); left != 2 {
		t.Errorf("left = %d, want the 2 that began", left)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		a.end()
		a.end()
	}()
	if left := a.wait(5 * time.Second); left != 0 {
		t.Errorf("left = %d after both ended", left)
	}
	// One that begins while nobody is left is counted like any other.
	a.begin()
	if left := a.wait(10 * time.Millisecond); left != 1 {
		t.Errorf("left = %d, want 1", left)
	}
	a.end()
}
