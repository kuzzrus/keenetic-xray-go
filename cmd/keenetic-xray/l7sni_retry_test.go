package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestCaptureRetriesLateWAN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		want := []time.Duration{0, 5, 15, 30, 60, 60, 5}
		last := time.Now()
		calls := 0
		runCaptureSessions(t.Context(), func() (bool, error) {
			if calls >= len(want) {
				t.Fatal("retried a disabled session")
			}
			if elapsed := time.Since(last); elapsed != want[calls]*time.Second {
				t.Fatalf("attempt %d after %s", calls, elapsed)
			}
			last = time.Now()
			calls++
			switch calls {
			case 6:
				return true, errors.New("read error after WAN came up")
			case 7:
				return false, nil
			default:
				return false, fmt.Errorf("%w: no default route", errCaptureNotReady)
			}
		}, t.Logf)
		if calls != len(want) {
			t.Fatalf("gave up after %d attempts", calls)
		}
	})
}

func TestCaptureRetryStopsOnCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		start := time.Now()
		runCaptureSessions(ctx, func() (bool, error) {
			return false, errCaptureNotReady
		}, t.Logf)
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("returned after %s", elapsed)
		}
	})
}
