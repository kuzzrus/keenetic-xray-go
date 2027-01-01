package botcontrol

import (
	"context"
	"sync"
	"time"
)

// DefaultStopGrace is how long a bot that has been told to stop lets what is
// answering a chat go on. A command waits for its router for up to
// DefaultResultTimeout, and the answer has to be sent after that.
const DefaultStopGrace = DefaultResultTimeout + 5*time.Second

// stopSettle is how long the answers that were ended are given to notice it.
const stopSettle = 2 * time.Second

// answering counts the goroutines that answer a chat: the one that handles a
// chat's messages in turn (inTurn) and every inBackground. The zero value is
// ready. It is not a sync.WaitGroup because a notice from another part of the
// server may start one at any moment, also while the bot waits for the rest.
type answering struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // closed when n gets to zero, while somebody waits
}

func (a *answering) begin() {
	a.mu.Lock()
	a.n++
	a.mu.Unlock()
}

func (a *answering) end() {
	a.mu.Lock()
	a.n--
	if a.n == 0 && a.idle != nil {
		close(a.idle)
		a.idle = nil
	}
	a.mu.Unlock()
}

// wait returns when nothing answers a chat any more, or after d: with how many
// are still at it.
func (a *answering) wait(d time.Duration) (left int) {
	a.mu.Lock()
	if a.n == 0 {
		a.mu.Unlock()
		return 0
	}
	if a.idle == nil {
		a.idle = make(chan struct{})
	}
	idle := a.idle
	a.mu.Unlock()

	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-idle:
		return 0
	case <-t.C:
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.n
	}
}

func (b *TelegramBot) stopGrace() time.Duration {
	if b.StopGrace > 0 {
		return b.StopGrace
	}
	return DefaultStopGrace
}

// answerContext is the context that what answers a chat works on: ctx's
// values, and an end of its own, the bot's grace after ctx's. Telegram is told
// that an update is done with before the update is handled -- on purpose, so
// that nothing is done twice (see confirm) -- and a command then waits for its
// router for tens of seconds. On ctx itself, a server that was told to stop
// dropped the message that was waiting its turn, and the answer of a command
// that a router had run already: nothing was left that could send either.
func (b *TelegramBot) answerContext(ctx context.Context) (context.Context, context.CancelFunc) {
	work, stop := context.WithCancel(context.WithoutCancel(ctx))
	grace := b.stopGrace()
	unhook := context.AfterFunc(ctx, func() {
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-t.C:
			stop()
		case <-work.Done():
		}
	})
	return work, func() {
		unhook()
		stop()
	}
}

// finish is the end of Run: what answers a chat gets the bot's grace to be
// through, and what is still at it after that is ended.
func (b *TelegramBot) finish(stop context.CancelFunc) {
	grace := b.stopGrace()
	if left := b.answers.wait(grace); left > 0 {
		b.logger().Printf("telegram: %d answer(s) not finished %s after the stop: ending them", left, grace)
	}
	stop()
	b.answers.wait(stopSettle)
}
