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
