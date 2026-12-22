package xraycore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// roomy is an install with space for both cores: the usual rename-over path.
func roomy(t *testing.T) (*tightEnv, Options) {
	t.Helper()
	e := newTightEnv(t, true)
	e.flash = 100 << 20
	base, _ := fakeRelease(t, "v9.9.9", "NEW-CORE")
	opts := e.opts(base)
	opts.Tag = "v9.9.9"
	opts.opkg = func(context.Context) error { t.Error("opkg was called"); return nil }
	return e, opts
}

func TestEnsure_ACoreThatRefusesOurConfigReplacesNothing(t *testing.T) {
	for name, flash := range map[string]int64{"rename-over": 100 << 20, "tight flash": 1 << 20} {
		for _, prefer := range []string{"vendored", ""} { // "" falls back to opkg, but never from a running core
			t.Run(name+"/prefer="+prefer, func(t *testing.T) {
				e, opts := roomy(t)
				e.flash = flash
				opts.Prefer = prefer
				said := errors.New(`xray -test: "settings.vnext" has been removed`)
				var asked string
				opts.Accepts = func(bin string) error {
					b, err := os.ReadFile(bin)
					if err != nil {
						t.Errorf("the check was given a core that is not there: %v", err)
					}
					asked = string(b)
					if e.read() != "OLD" {
						t.Error("the installed core was gone by the time the new one was checked")
					}
					return said
				}

				src, err := Ensure(context.Background(), opts)
				var refused *ConfigRefusedError
				if !errors.As(err, &refused) || !errors.Is(err, said) {
					t.Fatalf("Ensure = (%q, %v), want a *ConfigRefusedError wrapping what the core said", src, err)
				}
				if !strings.Contains(refused.Core, "v9.9.9") || !strings.Contains(err.Error(), "settings.vnext") {
					t.Errorf("the error does not name the core and its reason: %v", err)
				}
				if asked != "NEW-CORE" {
					t.Errorf("the check was asked about %q, want the downloaded core", asked)
				}
				if got := e.read(); got != "OLD" {
					t.Errorf("core = %q, want the installed one untouched", got)
				}
				e.noLeftovers()
			})
		}
	}
}

func TestEnsure_ACoreThatAcceptsOurConfigIsInstalled(t *testing.T) {
	e, opts := roomy(t)
	calls := 0
	opts.Accepts = func(bin string) error {
		calls++
		if bin == e.dest || filepath.Dir(bin) != filepath.Dir(e.dest) {
			t.Errorf("checked %q, want the temp file next to %q", bin, e.dest)
		}
		return nil
	}
	if src, err := Ensure(context.Background(), opts); err != nil || src != "vendored" {
		t.Fatalf("Ensure = (%q, %v), want (vendored, nil)", src, err)
	}
	if got := e.read(); got != "NEW-CORE" || calls != 1 {
		t.Errorf("core = %q after %d checks, want NEW-CORE after one", got, calls)
	}
}

// A core that does not even run is reported as such: the check is about
// configs, and is not reached.
func TestEnsure_TheConfigCheckComesAfterTheSmokeTest(t *testing.T) {
	e, opts := roomy(t)
	e.smokeErr = func(p string) error {
		if p != e.dest {
			return errors.New("exec format error")
		}
		return nil
	}
	opts.Accepts = func(string) error { t.Error("asked about a core that does not run"); return nil }
	_, err := Ensure(context.Background(), opts)
	var refused *ConfigRefusedError
	if err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), "does not run") {
		t.Fatalf("Ensure error = %v, want the smoke test's", err)
	}
}

// The check runs last before the rename, so a command that is out of time has
// to stop there: its caller can no longer restart xray onto the new core.
func TestEnsure_OutOfTimeKeepsTheInstalledCore(t *testing.T) {
	e, opts := roomy(t)
	ctx, cancel := context.WithCancel(context.Background())
	opts.Accepts = func(string) error { cancel(); return nil }
	if src, err := Ensure(ctx, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ensure = (%q, %v), want the context's error", src, err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want the installed one untouched", got)
	}
	e.noLeftovers()

	// With no core at all there is nothing to keep: a verified one goes in.
	e, opts = roomy(t)
	if err := os.Remove(e.dest); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	opts.Accepts = func(string) error { cancel(); return nil }
	if src, err := Ensure(ctx, opts); err != nil || e.read() != "NEW-CORE" {
		t.Errorf("first install: Ensure = (%q, %v), core %q", src, err, e.read())
	}
}

func TestTooOld(t *testing.T) {
	for line, want := range map[string]bool{
		"Xray 25.9.5 (Xray, Penetrates Everything.) abc (go1.25 linux/arm64)": true,
		"Xray 1.8.24 (Xray, Penetrates Everything.)":                          true,
		"Xray 25.10.15 (Xray, Penetrates Everything.)":                        false,
		"Xray 26.11.9 (Xray, Penetrates Everything.)":                         false,
		"Xray unknown":         false,
		"something else 1.2.3": false,
		"":                     false,
	} {
		if v, old := tooOld(line); old != want {
			t.Errorf("tooOld(%q) = (%q, %v), want %v", line, v, old, want)
		}
	}
}
