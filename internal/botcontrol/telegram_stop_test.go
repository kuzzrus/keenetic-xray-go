package botcontrol

import (
	"context"
	"strings"
	"testing"
	"time"
)

// botThatStops runs a bot. tell tells its Run to stop, as the server does; stop
// does that and returns once Run has.
func botThatStops(t *testing.T, bot *TelegramBot) (tell, stop func()) {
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
	return cancel, stop
}

// routerTakes sends text to the chat and returns the command that router-1
// takes for it. The router has asked for work before that: one that was never
// heard from is not waited for at all (enqueueAndWait), and which of the two
// the bot made of it would depend on who got there first.
func routerTakes(t *testing.T, fake *fakeTelegram, store *Store, text string) *Command {
	t.Helper()
	if cmd, err := store.Dequeue("router-1"); err != nil || cmd != nil {
		t.Fatalf("the router's first poll: %+v, %v; want nothing for it yet", cmd, err)
	}
	fake.push(1, text)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cmd, _ := store.Dequeue("router-1"); cmd != nil {
			return cmd
		}
	}
	t.Fatal("the command never reached the router's queue")
	return nil
}

// waitsItsTurn returns once a message of the chat is waiting behind the one
// that is being handled.
func waitsItsTurn(t *testing.T, bot *TelegramBot) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		bot.laneMu.Lock()
		n := len(bot.lanes[1])
		bot.laneMu.Unlock()
		if n == 1 {
			return
		}
	}
	t.Fatal("the second message never got in line")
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
		ResultTimeout: time.Minute, StopGrace: time.Minute,
	}
	tell, stop := botThatStops(t, bot)
	cmd := routerTakes(t, fake, store, "/status router-1")

	// The server is told to stop while the command is with the router, and
	// the router answers after that.
	tell()
	store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: "variant: full"})
	began := time.Now()
	stop()
	if took := time.Since(began); took > 20*time.Second {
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
		ResultTimeout: time.Minute, StopGrace: time.Minute,
	}
	tell, stop := botThatStops(t, bot)
	cmd := routerTakes(t, fake, store, "/status router-1") // waits for the router

	fake.push(1, "/routers") // waits for the message before it
	waitsItsTurn(t, bot)
	if texts := strings.Join(fake.sentTexts(), "\n"); strings.Contains(texts, "router-1 —") || strings.Contains(texts, "на связи") {
		t.Fatalf("the second message was answered out of turn:\n%s", texts)
	}

	tell()
	store.RecordResult("router-1", Result{CommandID: cmd.ID, Output: "variant: full"})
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
		ResultTimeout: 10 * time.Minute, StopGrace: 300 * time.Millisecond,
	}
	_, stop := botThatStops(t, bot)
	routerTakes(t, fake, store, "/status router-1") // and is never heard from again

	began := time.Now()
	stop()
	if took := time.Since(began); took < 250*time.Millisecond || took > time.Minute {
		t.Errorf("the stop took %s, want the grace of 300ms and not the router's ten minutes", took.Round(time.Millisecond))
	}
}

// And nothing is begun after it. A message that is still waiting its turn when
// the grace is over used to be handled all the same, on a context that had
// ended: its command went into the router's queue, and nobody was left to wait
// for the answer or to tell the chat that it was there.
func TestTelegramBot_Stop_BeginsNothingAfterTheGrace(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	bot := &TelegramBot{
		Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL,
		ResultTimeout: 10 * time.Minute, StopGrace: 300 * time.Millisecond,
	}
	_, stop := botThatStops(t, bot)
	routerTakes(t, fake, store, "/status router-1") // and is never heard from again

	// A change, not a question: one of those is taken back when it gets no
	// answer (await), and this would stay for the router to carry out.
	fake.push(1, "/restart router-1") // waits for the message before it
	waitsItsTurn(t, bot)
	stop()
	if n := store.PendingCount("router-1"); n != 0 {
		t.Errorf("%d command(s) went into the router's queue after the bot had stopped answering", n)
	}
}

// With nothing to answer, a stop is at once.
func TestTelegramBot_Stop_AtOnceWhenIdle(t *testing.T) {
	srv, _ := newFakeTelegram(t)
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: newBotStore(t), APIBase: srv.URL, StopGrace: time.Minute}
	_, stop := botThatStops(t, bot)
	began := time.Now()
	stop()
	if took := time.Since(began); took > 20*time.Second {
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
	ended := make(chan struct{})
	go func() {
		a.end()
		a.end()
		close(ended)
	}()
	if left := a.wait(time.Minute); left != 0 {
		t.Errorf("left = %d after both ended", left)
	}
	<-ended
	// One that begins while nobody is left is counted like any other.
	a.begin()
	if left := a.wait(10 * time.Millisecond); left != 1 {
		t.Errorf("left = %d, want 1", left)
	}
	a.end()
}

// A message that was taken for handling a moment before the grace ran out gets
// to its command after it. The command is not put into the router's queue
// then: nobody is left to wait for the answer, or to say that it went.
func TestTelegramBot_Stop_NothingIsQueuedOnceTheGraceIsOver(t *testing.T) {
	store := newBotStore(t)
	mustRegister(t, store, "router-1")
	work, stop := context.WithCancel(context.Background())
	bot := &TelegramBot{Store: store, work: work}

	if _, err := bot.enqueue("router-1", ActionDaemonRestart, nil); err != nil {
		t.Fatalf("while the bot works: %v", err)
	}
	if cmd, _ := store.Dequeue("router-1"); cmd == nil || cmd.Action != ActionDaemonRestart {
		t.Fatalf("while the bot works: the router got %+v, want the restart", cmd)
	}

	stop()
	_, err := bot.enqueue("router-1", ActionDaemonRestart, nil)
	if err == nil || !strings.Contains(notQueued(err), "останавливается") {
		t.Fatalf("after the grace: %v, want a refusal that says why", err)
	}
	if cmd, _ := store.Dequeue("router-1"); cmd != nil {
		t.Errorf("after the grace the router still got %+v", cmd)
	}
}
