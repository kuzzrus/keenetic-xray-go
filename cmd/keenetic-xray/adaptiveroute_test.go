package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// TestLoadAdaptiveState: what the classify loop starts from, and when the
// redirect set has to be emptied along with it.
func TestLoadAdaptiveState(t *testing.T) {
	const addr = "198.51.100.10"
	saved := func(t *testing.T, path string) {
		s := classifier.NewState()
		s.OK[0][addr] = time.Now().Add(time.Hour)
		if err := classifier.SaveState(path, s); err != nil {
			t.Fatal(err)
		}
	}
	write := func(t *testing.T, path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const old = `{"Test":[{},{}],"OK":[{"198.51.100.10":"2099-01-01T00:00:00Z"},{}],"Cooldown":[{},{}]}`

	cases := []struct {
		name     string
		setup    func(t *testing.T, state, marker string)
		flushErr error
		kept     bool // the saved address survives
		flushed  bool // the redirect set was emptied
		log      string
	}{
		{name: "first run", setup: func(*testing.T, string, string) {}},
		{name: "saved by this version", setup: func(t *testing.T, state, _ string) { saved(t, state) }, kept: true},
		{name: "saved by an older one", setup: func(t *testing.T, state, _ string) { write(t, state, old) }, flushed: true, log: "starting with an empty list"},
		{name: "the same, and the set cannot be emptied", setup: func(t *testing.T, state, _ string) { write(t, state, old) },
			flushErr: errors.New("ipset: no such set"), flushed: true, log: "emptying the redirect set judged by an older version: ipset: no such set"},
		{name: "damaged", setup: func(t *testing.T, state, _ string) { write(t, state, "{") }},
		{name: "flush asked for", setup: func(t *testing.T, state, marker string) { saved(t, state); write(t, marker, "") }, log: "requested via flush"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			statePath, marker := filepath.Join(dir, "state.json"), filepath.Join(dir, "state.json.reset")
			c.setup(t, statePath, marker)
			flushed := false
			var log strings.Builder
			state := loadAdaptiveState(statePath, marker,
				func() error { flushed = true; return c.flushErr },
				func(format string, a ...any) { fmt.Fprintf(&log, format+"\n", a...) })

			if state == nil {
				t.Fatal("no state to start from")
			}
			if _, ok := state.OK[0][addr]; ok != c.kept {
				t.Errorf("the saved address kept = %v, want %v", ok, c.kept)
			}
			if flushed != c.flushed {
				t.Errorf("redirect set emptied = %v, want %v", flushed, c.flushed)
			}
			if got := log.String(); (c.log == "") != (got == "") || !strings.Contains(got, c.log) {
				t.Errorf("log = %q, want %q in it", got, c.log)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("the flush marker must not survive the start it was meant for")
			}
		})
	}
}

// TestExclusionLookupFor is the regression test for AR-06: exclusions
// (in particular DisableRussianExclusion) used to be wired into clsCfg
// only when the classifier was first built, so flipping the setting live
// -- via the bot, with no daemon restart -- silently did nothing until
// AdaptiveRoute.Enabled was toggled off and back on. exclusionLookupFor
// is what adaptiveRouteClassifyLoop now calls every tick (alongside
// OKTTL/BlockThreshold, which already worked this way) instead of only
// once.
func TestExclusionLookupFor(t *testing.T) {
	cfg := config.Default()
	cfg.AdaptiveRoute.DisableRussianExclusion = false
	if got := exclusionLookupFor(cfg); got == nil {
		t.Error("exclusionLookupFor = nil, want georanges.Lookup when the exclusion is enabled")
	}

	cfg.AdaptiveRoute.DisableRussianExclusion = true
	if got := exclusionLookupFor(cfg); got != nil {
		t.Error("exclusionLookupFor = non-nil, want nil once the exclusion is disabled")
	}

	// And back on -- the live-toggle path this bug was about.
	cfg.AdaptiveRoute.DisableRussianExclusion = false
	if got := exclusionLookupFor(cfg); got == nil {
		t.Error("exclusionLookupFor = nil, want georanges.Lookup once re-enabled")
	}
}

// TestExclusionOverlapFor mirrors TestExclusionLookupFor for the
// block-level veto. Wired independently of the address-level one on
// purpose (see exclusionOverlapFor's doc comment), so it needs its own
// coverage of the same live-toggle path -- a DisableRussianExclusion
// that switched one and not the other would leave the daemon half
// vetoing, which is worse than either consistent state.
func TestExclusionOverlapFor(t *testing.T) {
	cfg := config.Default()
	cfg.AdaptiveRoute.DisableRussianExclusion = false
	if got := exclusionOverlapFor(cfg); got == nil {
		t.Error("exclusionOverlapFor = nil, want georanges.Overlaps when the exclusion is enabled")
	}

	cfg.AdaptiveRoute.DisableRussianExclusion = true
	if got := exclusionOverlapFor(cfg); got != nil {
		t.Error("exclusionOverlapFor = non-nil, want nil once the exclusion is disabled")
	}

	cfg.AdaptiveRoute.DisableRussianExclusion = false
	if got := exclusionOverlapFor(cfg); got == nil {
		t.Error("exclusionOverlapFor = nil, want georanges.Overlaps once re-enabled")
	}
}

// TestExclusionTogglesMoveTogether: the two vetoes are separate fields
// driven by one setting, so the invariant worth asserting is that they
// are never in disagreement about it.
func TestExclusionTogglesMoveTogether(t *testing.T) {
	cfg := config.Default()
	for _, disabled := range []bool{false, true, false} {
		cfg.AdaptiveRoute.DisableRussianExclusion = disabled
		lookupOff := exclusionLookupFor(cfg) == nil
		overlapOff := exclusionOverlapFor(cfg) == nil
		if lookupOff != overlapOff {
			t.Errorf("DisableRussianExclusion=%v: lookup nil=%v but overlap nil=%v -- the two vetoes disagree",
				disabled, lookupOff, overlapOff)
		}
		if lookupOff != disabled {
			t.Errorf("DisableRussianExclusion=%v: vetoes off=%v, want %v", disabled, lookupOff, disabled)
		}
	}
}
