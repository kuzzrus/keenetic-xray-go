package botcontrol

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// settle waits until the notices are out.
func settle(t *testing.T, b *TelegramBot) {
	t.Helper()
	for range 1000 {
		b.notices.mu.Lock()
		sending := b.notices.sending
		b.notices.mu.Unlock()
		if !sending {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the notices are not getting out")
}

// Telegram cannot be reached for a while. Who has something to announce does not
// wait, and nothing is lost.
func TestNotices_OutageOfTelegram(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	var tries int // guarded by fake.mu
	down := true
	fake.refuse = func(chat int64) (int, int) {
		tries++
		switch {
		case chat == 2:
			return http.StatusForbidden, 0 // has blocked the bot
		case down:
			return http.StatusBadGateway, 0
		}
		return 0, 0
	}
	store := newBotStore(t)
	mustRegister(t, store, "home")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true, 2: true, 3: true}, Store: store, APIBase: srv.URL}
	b.notices.pause = 5 * time.Millisecond

	began := time.Now()
	b.NotifyOffline("home", false)
	b.NotifyOffline("home", true)
	b.NotifyEvent("home", Event{Kind: "failover", Text: "⚡ на backup"})
	if took := time.Since(began); took > time.Second {
		t.Errorf("announcing took %s", took)
	}
	fake.waitFor(t, 5*time.Second, "some tries", func() string {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if tries >= 3 {
			down = false
			return "ok"
		}
		return ""
	})
	settle(t, b)
	for _, chat := range []int64{1, 3} {
		var got []string
		for _, m := range fake.sentTo(chat) {
			got = append(got, m.Text)
		}
		if len(got) != 3 || !strings.Contains(got[0], "не выходит") || !strings.Contains(got[1], "снова на связи") || !strings.Contains(got[2], "backup") {
			t.Errorf("chat %d got %q, want all three in order", chat, got)
		}
	}
}

func TestNotices_AgeAndLimit(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, APIBase: srv.URL}
	b.notices.sending = true // nobody takes them out yet
	for i := range noticeLimit + 5 {
		b.NotifyServer(fmt.Sprintf("notice %d.", i))
	}
	b.notices.queue[0].at = time.Now().Add(-3 * time.Hour)
	b.notices.sending = false
	b.NotifyServer("the last one")
	settle(t, b)
	got := fake.sentTexts()
	if len(got) != noticeLimit || got[len(got)-1] != "the last one" || got[0] != "notice 6." {
		t.Fatalf("%d sent, from %q to %q", len(got), got[0], got[len(got)-1])
	}
	b.notices.sending = true
	b.NotifyServer("old news")
	b.notices.queue[0].at = time.Now().Add(-3 * time.Hour)
	b.notices.sending = false
	b.NotifyServer("news")
	settle(t, b)
	if got := fake.sentTexts()[noticeLimit:]; len(got) != 2 || got[0] != "⏱ 3h назад:\nold news" || got[1] != "news" {
		t.Errorf("sent %q", got)
	}
}

// Telegram asks for a short pause: the reply is sent after it.
func TestSend_KeepsAPause(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	n := 0
	fake.refuse = func(int64) (int, int) {
		if n++; n == 1 {
			return http.StatusTooManyRequests, 1
		}
		return 0, 0
	}
	b := &TelegramBot{Token: "t", APIBase: srv.URL}
	b.initClient()
	if id := b.sendMessageKB(t.Context(), 1, "hello", inlineKeyboard{}); id == 0 {
		t.Error("not sent")
	}
}

// A daemon that dies right after each start is watched over by cron.
func TestNotifyEvent_DaemonStartsOverAndOver(t *testing.T) {
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "home")
	b := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL}
	for range 30 {
		b.NotifyEvent("home", Event{Kind: "daemon_start", Text: "▶️ демон запущен"})
	}
	settle(t, b)
	got := fake.sentTexts()
	if len(got) != flapThreshold || !strings.Contains(got[len(got)-1], "снова и снова") {
		t.Errorf("sent %q", got)
	}
}
