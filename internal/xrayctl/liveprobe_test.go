package xrayctl

import (
	"errors"
	"testing"
	"time"
)

func TestRecentLiveProbe(t *testing.T) {
	t.Cleanup(ForgetLiveProbe)
	ForgetLiveProbe()
	if _, ok := RecentLiveProbe(time.Hour); ok {
		t.Error("a result before any probe")
	}
	dead := errors.New("dead")
	NoteLiveProbe(dead)
	if err, ok := RecentLiveProbe(time.Hour); !ok || !errors.Is(err, dead) {
		t.Errorf("got (%v, %v), want the failure", err, ok)
	}
	NoteLiveProbe(nil)
	if err, ok := RecentLiveProbe(time.Hour); !ok || err != nil {
		t.Errorf("got (%v, %v), want the later success", err, ok)
	}
	if _, ok := RecentLiveProbe(0); ok {
		t.Error("a result older than allowed was used")
	}
	ForgetLiveProbe()
	if _, ok := RecentLiveProbe(time.Hour); ok {
		t.Error("a forgotten result came back")
	}
}

// Adaptive routing takes its rules out on two failures in a row, and borrows
// the failover loop's result for one where there is a fresh one. One result
// is one failure: taken once.
func TestTakeLiveProbe_OneCheckIsGivenOnce(t *testing.T) {
	t.Cleanup(ForgetLiveProbe)
	ForgetLiveProbe()
	if _, _, ok := TakeLiveProbe(time.Hour); ok {
		t.Fatal("a result with none noted")
	}
	dead := errors.New("dead")
	before := time.Now()
	NoteLiveProbe(dead)
	at, err, ok := TakeLiveProbe(time.Hour)
	if !ok || !errors.Is(err, dead) || at.Before(before) || at.After(time.Now()) {
		t.Fatalf("TakeLiveProbe = %v, %v, %v; want the failure, and when it was noted", at, err, ok)
	}
	if _, _, ok := TakeLiveProbe(time.Hour); ok {
		t.Error("the same check was given twice")
	}
	if err, ok := RecentLiveProbe(time.Hour); !ok || !errors.Is(err, dead) {
		t.Errorf("RecentLiveProbe after it = %v, %v; want the result still there for who only looks", err, ok)
	}
	NoteLiveProbe(nil)
	if _, err, ok := TakeLiveProbe(time.Hour); !ok || err != nil {
		t.Errorf("the next check = %v, %v; want it given", err, ok)
	}
	NoteLiveProbe(nil)
	if _, _, ok := TakeLiveProbe(0); ok {
		t.Error("a result older than asked for was given")
	}
}
