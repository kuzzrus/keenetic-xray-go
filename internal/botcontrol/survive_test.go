package botcontrol

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

// logText is where a bot that runs in the background can log to while the test
// looks at it.
type logText struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logText) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// A mistake in the answer to one button must not take the server down: every
// router would be out of reach until it is up again.
func TestSurvive(t *testing.T) {
	ts, fake := newFakeTelegram(t)
	var logged logText
	// Without a store, everything about routers is such a mistake.
	bot := &TelegramBot{Token: "TESTTOKEN", APIBase: ts.URL, AllowedChats: map[int64]bool{1: true}, Logger: log.New(&logged, "", 0)}
	runBotInBackground(t, bot)

	for what, do := range map[string]func(){
		"a command":  func() { fake.push(1, "/routers") },
		"a button":   func() { fake.pushCallback(1, 7, "routers") },
		"background": func() { bot.inBackground(1, func() { panic("a mistake") }) },
	} {
		sent := len(fake.sentTexts())
		do()
		fake.waitFor(t, 5*time.Second, "the answer to "+what, func() string {
			for _, text := range fake.sentTexts()[sent:] {
				if strings.Contains(text, "Внутренняя ошибка") {
					return text
				}
			}
			return ""
		})
	}
	fake.push(1, "/help")
	waitSent(t, fake, 5*time.Second, "/add_router")
	if got := logged.String(); !strings.Contains(got, "panic: a mistake") || !strings.Contains(got, "survive_test.go") {
		t.Errorf("the log has no trace of where it was:\n%s", got)
	}
	// A chat that may not use the bot is not to learn that there is one.
	sent := len(fake.sentTexts())
	func() {
		defer bot.survive(666)
		panic("a stranger's mistake")
	}()
	if got := fake.sentTexts()[sent:]; len(got) != 0 {
		t.Errorf("sent to a stranger: %q", got)
	}
}

// Pressing these two while the router was away took the whole server down
// (v0.28.3 to v0.32.140).
func TestRoutesReports_NoAnswer(t *testing.T) {
	for _, button := range []string{"rtSt:home", "rtManual:home"} {
		ts, fake := newFakeTelegram(t)
		store := newBotStore(t)
		mustRegister(t, store, "home")
		polls(t, store, "home")
		bot := &TelegramBot{Token: "TESTTOKEN", APIBase: ts.URL, AllowedChats: map[int64]bool{1: true}, Store: store, ResultTimeout: 20 * time.Millisecond}
		stop := runBotInBackground(t, bot)
		fake.pushCallback(1, 7, button)
		fake.waitForEditContaining(t, 5*time.Second, "роутер не ответил")
		stop()
	}
}
