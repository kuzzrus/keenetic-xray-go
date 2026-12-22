package main

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// With a fresh failover result no connection is opened; without one the
// tunnel is checked for real.
func TestLiveEgress_UsesTheFailoverResultWhileItIsFresh(t *testing.T) {
	t.Cleanup(xrayctl.ForgetLiveProbe)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialed := make(chan struct{}, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed <- struct{}{}
			c.Close()
		}
	}()
	cfg := config.Default()
	cfg.Failover.SOCKSPort = ln.Addr().(*net.TCPAddr).Port
	cfg.Failover.HealthCheckURL = "http://example.invalid/"
	cfg.Failover.HealthCheckFallbackURLs = nil
	cfg.Failover.CheckRetries = 0

	xrayctl.NoteLiveProbe(nil)
	if err := liveEgress(context.Background(), cfg); err != nil {
		t.Errorf("fresh success: %v", err)
	}
	dead := errors.New("dead")
	xrayctl.NoteLiveProbe(dead)
	if err := liveEgress(context.Background(), cfg); !errors.Is(err, dead) {
		t.Errorf("fresh failure: got %v", err)
	}
	if len(dialed) != 0 {
		t.Error("a connection was opened although the answer was known")
	}

	xrayctl.ForgetLiveProbe()
	if err := liveEgress(context.Background(), cfg); err == nil {
		t.Error("a proxy that hangs up counted as a working tunnel")
	}
	if len(dialed) == 0 {
		t.Error("nothing was checked without a fresh result")
	}
}
