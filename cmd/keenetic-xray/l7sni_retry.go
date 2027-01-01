package main

import (
	"context"
	"errors"
	"time"
)

// Capture may be ready later than the daemon, especially the default
// route on a cold boot. Only retry setup steps after dependencies are
// present. Retrying a failed package install would keep invoking opkg.
var errCaptureNotReady = errors.New("capture not ready")

func runCaptureSessions(ctx context.Context, session func() (bool, error), logf func(string, ...any)) {
	delays := [...]time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute}
	attempt := 0
	for ctx.Err() == nil {
		started, err := session()
		if ctx.Err() != nil || (!started && !errors.Is(err, errCaptureNotReady)) {
			return
		}
		if started {
			attempt = 0
		}
		wait := delays[attempt]
		if !started {
			attempt = min(attempt+1, len(delays)-1)
		}
		logf("l7sni: capture unavailable (%v), retrying in %s", err, wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
