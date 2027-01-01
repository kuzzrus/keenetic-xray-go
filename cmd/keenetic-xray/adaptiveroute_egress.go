package main

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
)

// egressWatch asks whether the tunnel works for adaptiveRouteClassifyLoop, on a
// goroutine of its own.
//
// The loop used to ask itself, every healthCheckInterval, and a probe of a
// tunnel that is going down takes up to ten seconds. For that long nothing was
// classified, no result of a direct check was taken, and the names that the L7
// capture and the DNS answers hand over piled up in a buffer of 64 and were
// dropped past it -- names that are only of use if they are there before the
// client's connection is. With one profile there is no failover result to
// borrow (liveEgress), so that was every fifteen seconds of an outage.
//
// What the loop does about an answer has not moved: it still counts the
// failures and changes the rules itself, which is what keeps that in one
// goroutine.
type egressWatch struct {
	// C gets a value when an answer is waiting that liveEgress has not taken.
	// A value in it means that there is one: both are changed under mu.
	C    chan struct{}
	stop context.CancelFunc
	done chan struct{}

	mu     sync.Mutex
	answer egressAnswer
	have   bool
}

// egressAnswer is whether the tunnel worked (err is nil), and when that was
// found out.
type egressAnswer struct {
	err error
	at  time.Time
}

// watchedEgress is the watch that liveEgress takes its answers from, nil when
// none runs.
var watchedEgress atomic.Pointer[egressWatch]

// watchEgress starts the watch of the daemon: a question every
// healthCheckInterval for as long as adaptive routing is on.
func watchEgress(ctx context.Context) *egressWatch {
	return startEgressWatch(ctx, healthCheckInterval, func(ctx context.Context) (egressAnswer, bool) {
		cfg, err := config.Load(configPath())
		if err != nil || !cfg.AdaptiveRoute.Enabled || !keenetic.Available() {
			return egressAnswer{}, false // nothing to look after: the loop is not woken
		}
		return probeEgress(ctx, cfg), true
	})
}

// startEgressWatch asks every interval. ask reports whether there was anything
// to ask at all.
func startEgressWatch(ctx context.Context, every time.Duration, ask func(context.Context) (answer egressAnswer, asked bool)) *egressWatch {
	ctx, stop := context.WithCancel(ctx)
	w := &egressWatch{C: make(chan struct{}, 1), stop: stop, done: make(chan struct{})}
	watchedEgress.Store(w)
	go func() {
		defer close(w.done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			answer, asked := ask(ctx)
			if !asked || ctx.Err() != nil {
				continue // a probe that was cut short by the stop says nothing
			}
			w.put(answer)
		}
	}()
	return w
}

// put leaves answer for the loop, in place of one it has not come for, and
// wakes it.
func (w *egressWatch) put(answer egressAnswer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.answer, w.have = answer, true
	select {
	case w.C <- struct{}{}:
	default: // the loop has not come for the last one yet; it will find this one
	}
}

// Stop ends the watch and waits for a question under way to be given up.
func (w *egressWatch) Stop() {
	w.stop()
	<-w.done
	watchedEgress.CompareAndSwap(w, nil)
}

// take returns the answer that is waiting, once, unless it was found out
// longer than maxAge ago: the loop may have been held up by the rules it was
// changing. That is the age of the check, not of its arrival here: a result of
// the failover daemon's is some seconds old when the watch borrows it, and
// used to be dated anew.
//
// The loop is not woken again for what it has taken. Woken for one answer, it
// may find the next one here already, with the wake-up for that one waiting in
// C: it came back for an answer that was gone, and made the probe itself --
// the ten seconds this watch is there to keep out of the loop.
func (w *egressWatch) take(maxAge time.Duration) (err error, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.have {
		return nil, false
	}
	select {
	case <-w.C:
	default:
	}
	err, fresh := w.answer.err, time.Since(w.answer.at) < maxAge
	w.answer, w.have = egressAnswer{}, false
	return err, fresh
}

// liveEgress says whether the tunnel works right now. In the daemon the answer
// is there already, see egressWatch; anybody else asks and waits. So does the
// daemon's loop where the answer is too old to go by, as it always did: it has
// been held up for a quarter of a minute by then, and what the tunnel was like
// before that is not what to change the rules on.
func liveEgress(ctx context.Context, cfg *config.Config) error {
	if w := watchedEgress.Load(); w != nil {
		if err, ok := w.take(healthCheckInterval); ok {
			return err
		}
	}
	return probeEgress(ctx, cfg).err
}
