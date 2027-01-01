package main

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// dialCounter is a SOCKS port that hangs up on everybody: a probe of it fails,
// and shows in dials.
func dialCounter(t *testing.T) (cfg *config.Config, dials *atomic.Int64) {
	t.Helper()
	t.Cleanup(xrayctl.ForgetLiveProbe)
	xrayctl.ForgetLiveProbe()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	dials = &atomic.Int64{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			c.Close()
		}
	}()
	cfg = config.Default()
	cfg.Failover.SOCKSPort = ln.Addr().(*net.TCPAddr).Port
	cfg.Failover.HealthCheckURL = "http://example.invalid/"
	cfg.Failover.HealthCheckFallbackURLs = nil
	cfg.Failover.CheckRetries = 0
	return cfg, dials
}

func awaitSignal(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// The probe of a tunnel that is going down takes many seconds, and used to be
// made by the classify loop itself. The loop is only told when the answer is
// there, and takes it without asking anybody.
func TestEgressWatch_TheLoopDoesNotWaitForTheProbe(t *testing.T) {
	cfg, dials := dialCounter(t)
	dead := errors.New("the tunnel is down")
	asking, answer := make(chan struct{}, 8), make(chan error)
	w := startEgressWatch(context.Background(), 5*time.Millisecond, func(ctx context.Context) (egressAnswer, bool) {
		asking <- struct{}{}
		select {
		case err := <-answer:
			return egressAnswer{err: err, at: time.Now()}, true
		case <-ctx.Done():
			return egressAnswer{err: ctx.Err(), at: time.Now()}, true
		}
	})
	defer w.Stop()

	awaitSignal(t, asking, "the first question")
	select {
	case <-w.C:
		t.Fatal("the loop was woken while the question was still under way")
	case <-time.After(50 * time.Millisecond): // the loop goes on classifying meanwhile
	}

	answer <- dead
	awaitSignal(t, w.C, "the answer")
	if err := liveEgress(context.Background(), cfg); !errors.Is(err, dead) {
		t.Errorf("liveEgress = %v, want the answer of the watch", err)
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("%d connection(s) made by the loop itself, want none: the answer was there", n)
	}

	// Taken once. Anybody who asks without having been told makes the probe.
	if err := liveEgress(context.Background(), cfg); err == nil || errors.Is(err, dead) {
		t.Errorf("a second liveEgress = %v, want a probe of its own that fails", err)
	}
	if dials.Load() == 0 {
		t.Error("nothing was probed although no answer was waiting")
	}

	awaitSignal(t, asking, "the next question")
	answer <- nil
	awaitSignal(t, w.C, "the next answer")
	if err := liveEgress(context.Background(), cfg); err != nil {
		t.Errorf("after the tunnel came back: %v", err)
	}
}

// With adaptive routing off there is nothing to ask, and nobody is woken.
func TestEgressWatch_NothingToLookAfter(t *testing.T) {
	asked := make(chan struct{}, 64)
	w := startEgressWatch(context.Background(), time.Millisecond, func(context.Context) (egressAnswer, bool) {
		select {
		case asked <- struct{}{}:
		default: // a test that was held up has enough of them; Stop waits for this to return
		}
		return egressAnswer{}, false
	})
	defer w.Stop()
	for i := 0; i < 3; i++ {
		awaitSignal(t, asked, "a question")
	}
	select {
	case <-w.C:
		t.Error("the loop was woken for nothing")
	default:
	}
}

// An answer that the loop comes for late says nothing about now. How old it is
// is counted from the check, not from when the watch got it: what it borrows
// from the failover daemon is some seconds old already, and "works" from back
// then used to pass for the answer of this moment.
func TestEgressWatch_AnOldAnswerIsNotTaken(t *testing.T) {
	cfg, dials := dialCounter(t)
	once := make(chan struct{}, 1)
	once <- struct{}{}
	w := startEgressWatch(context.Background(), time.Millisecond, func(ctx context.Context) (egressAnswer, bool) {
		select {
		case <-once:
			return egressAnswer{at: time.Now().Add(-2 * healthCheckInterval)}, true // "worked", and long ago
		case <-ctx.Done():
			return egressAnswer{}, false
		}
	})
	defer w.Stop()
	awaitSignal(t, w.C, "the answer")
	if err := liveEgress(context.Background(), cfg); err == nil {
		t.Error("an answer from long ago was taken for the state of the tunnel")
	}
	if dials.Load() == 0 {
		t.Error("nothing was probed")
	}
}

// Woken for one answer, the loop may find the next one there already. It takes
// that, and is not woken once more for an answer that is gone: it used to come
// back, find nothing, and make the probe itself.
func TestEgressWatch_NoSecondWakeForWhatWasTaken(t *testing.T) {
	cfg, dials := dialCounter(t)
	dead := errors.New("the tunnel is down")
	w := startEgressWatch(context.Background(), time.Hour, nil) // asks nobody in this test's time
	defer w.Stop()

	w.put(egressAnswer{at: time.Now()})
	awaitSignal(t, w.C, "the first answer")
	w.put(egressAnswer{err: dead, at: time.Now()}) // the next one, before the loop has taken the first
	if err := liveEgress(context.Background(), cfg); !errors.Is(err, dead) {
		t.Errorf("liveEgress = %v, want the latest answer", err)
	}
	select {
	case <-w.C:
		t.Error("the loop is woken again, for an answer it has taken")
	default:
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("%d probe(s) by the loop itself, want none", n)
	}
}

// A daemon that stops does not leave the question behind, and a probe cut
// short by the stop is not an answer.
func TestEgressWatch_Stop(t *testing.T) {
	cfg, dials := dialCounter(t)
	asking := make(chan struct{}, 1)
	w := startEgressWatch(context.Background(), time.Millisecond, func(ctx context.Context) (egressAnswer, bool) {
		select {
		case asking <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return egressAnswer{err: ctx.Err(), at: time.Now()}, true
	})
	awaitSignal(t, asking, "the question")
	stopped := make(chan struct{})
	go func() { w.Stop(); close(stopped) }()
	awaitSignal(t, stopped, "the stop")
	select {
	case <-w.C:
		t.Error("the cut-short probe was handed on as an answer")
	default:
	}
	if watchedEgress.Load() != nil {
		t.Error("the stopped watch is still the one that answers")
	}
	if err := liveEgress(context.Background(), cfg); err == nil || dials.Load() == 0 {
		t.Errorf("after the stop: %v, %d dial(s); want a probe of its own", err, dials.Load())
	}
}

// Two failures in a row are what the rules are taken out on, and they have to
// be two checks. The failover loop's result is borrowed for one of them; held
// up by a few seconds, the watch found that same result still fresh at its
// next turn, and one failed check of the tunnel was two.
func TestProbeEgress_OneFailoverResultIsNotTwoFailures(t *testing.T) {
	cfg, dials := dialCounter(t)
	xrayctl.NoteLiveProbe(errors.New("dead"))
	if a := probeEgress(context.Background(), cfg); a.err == nil || dials.Load() != 0 {
		t.Fatalf("the first time: err %v, %d connection(s); want the failover result and no probe", a.err, dials.Load())
	}
	probeEgress(context.Background(), cfg)
	if dials.Load() == 0 {
		t.Error("the same failover result was gone by twice: nothing was checked the second time")
	}
}
