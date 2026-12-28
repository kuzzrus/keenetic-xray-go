package botcontrol

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"
)

const (
	noticeLimit  = 100            // how many notices wait for Telegram at most
	noticeMaxAge = 12 * time.Hour // after which one is given up
	noticeLate   = time.Minute    // from when on one says how old it is
	noticePause  = 5 * time.Second
)

// notice is a message that nobody has asked for: it must get through by itself.
type notice struct {
	chatID int64
	text   string
	kb     inlineKeyboard
	at     time.Time
}

// notices sends them one after the other, in order, and again for as long as
// Telegram cannot be reached or wants a pause. Who has something to announce does
// not wait for that: often it is the request of a router.
type notices struct {
	mu      sync.Mutex
	queue   []*notice
	sending bool
	pause   time.Duration // 0 -> noticePause
}

// announce sends text to the given chats, whenever that works out.
func (b *TelegramBot) announce(text string, kb inlineKeyboard, chats ...int64) {
	n := &b.notices
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, chat := range chats {
		n.queue = append(n.queue, &notice{chatID: chat, text: text, kb: kb, at: time.Now()})
	}
	if over := len(n.queue) - noticeLimit; over > 0 {
		b.logger().Printf("telegram: dropping %d old notices", over)
		n.queue = slices.Delete(n.queue, 0, over)
	}
	if !n.sending && len(n.queue) > 0 {
		n.sending = true
		b.initClient()
		go b.sendNotices()
	}
}

func (b *TelegramBot) everyChat() []int64 {
	var chats []int64
	for chat, allowed := range b.AllowedChats {
		if allowed {
			chats = append(chats, chat)
		}
	}
	slices.Sort(chats)
	return chats
}

func (b *TelegramBot) sendNotices() {
	n := &b.notices
	first := n.pause
	if first <= 0 {
		first = noticePause
	}
	pause := first
	for {
		n.mu.Lock()
		if len(n.queue) == 0 {
			n.sending = false
			n.mu.Unlock()
			return
		}
		next := n.queue[0]
		n.mu.Unlock()

		text, age := next.text, time.Since(next.at)
		if age > noticeLate {
			text = "⏱ " + shortDur(age) + " назад:\n" + text
		}
		_, err := b.trySend(context.Background(), next.chatID, text, next.kb, "")
		if err != nil {
			b.logger().Printf("telegram: notice: %s", b.scrubToken(err))
		}
		var answer *apiError
		errors.As(err, &answer)
		// A refusal is for good, unless it is about the pace: a chat that has
		// blocked the bot must not keep the notices from the others.
		refused := answer != nil && answer.code < 500 && answer.code != http.StatusTooManyRequests
		if err != nil && !refused && age < noticeMaxAge {
			wait := pause
			if answer != nil {
				wait = max(wait, answer.retryAfter)
			}
			time.Sleep(wait)
			pause = min(2*pause, 5*time.Minute)
			continue
		}
		pause = first
		n.mu.Lock()
		if len(n.queue) > 0 && n.queue[0] == next {
			n.queue = n.queue[1:]
		}
		n.mu.Unlock()
	}
}
