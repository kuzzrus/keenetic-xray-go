package main

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

func TestAdaptiveHealthRetriesCleanupAndRestore(t *testing.T) {
	t.Cleanup(func() { adaptiveRouteFailedOpen.Store(false) })
	var h adaptiveHealth
	clears, restores := 0, 0
	clearRules := func() error {
		clears++
		if !adaptiveRouteFailedOpen.Load() {
			t.Fatal("repair could still install rules")
		}
		if clears == 1 {
			return errors.New("busy")
		}
		return nil
	}
	restore := func() error {
		restores++
		if restores == 1 {
			return errors.New("LAN not up")
		}
		return nil
	}
	probe := func(ok bool) { h.update(ok, clearRules, restore, t.Logf) }
	probe(false)
	if clears != 0 {
		t.Fatal("cleared after one failure")
	}
	probe(false)
	if h.cleared || !adaptiveRouteFailedOpen.Load() {
		t.Fatal("cleanup failed, must remain pending")
	}
	probe(false)
	probe(false)
	if !h.cleared || clears != 2 {
		t.Fatalf("cleanup attempts: %d", clears)
	}
	probe(true)
	if !adaptiveRouteFailedOpen.Load() {
		t.Fatal("resumed without working rules")
	}
	probe(true)
	if adaptiveRouteFailedOpen.Load() || restores != 2 {
		t.Fatal("did not resume after successful restore")
	}
}

func TestAdaptiveReconcileRechecksIntent(t *testing.T) {
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	cfg := config.Default()
	cfg.AdaptiveRoute.Enabled = true
	if err := cfg.Save(configPath()); err != nil {
		t.Fatal(err)
	}
	opts := adaptiveDaemonRules("br0", cfg, false)
	if err := opts.Check(); err != nil {
		t.Fatal(err)
	}
	adaptiveRouteFailedOpen.Store(true)
	t.Cleanup(func() { adaptiveRouteFailedOpen.Store(false) })
	if opts.Check() == nil {
		t.Fatal("late repair can undo fail-open")
	}
	if err := adaptiveDaemonRules("br0", cfg, true).Check(); err != nil {
		t.Fatal(err)
	}
	adaptiveRouteFailedOpen.Store(false)
	cfg.AdaptiveRoute.Enabled = false
	if err := cfg.Save(configPath()); err != nil {
		t.Fatal(err)
	}
	if opts.Check() == nil {
		t.Fatal("late repair can undo disable")
	}
}
