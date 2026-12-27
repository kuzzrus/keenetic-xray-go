package xraycore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// tightEnv is a router whose flash cannot hold two cores: a flash directory
// holding an "OLD" core, a RAM staging directory, and the hooks that make the
// free-space and in-use answers whatever a test needs.
type tightEnv struct {
	t        *testing.T
	dest     string
	stage    string
	flash    int64 // what the flash directory reports free
	ram      int64 // what the staging directory reports free
	running  bool  // some process runs the core at dest
	lowRAM   bool  // the core has to go in unpacked
	smoked   []string
	smokeErr func(path string) error
}

func newTightEnv(t *testing.T, withOld bool) *tightEnv {
	t.Helper()
	e := &tightEnv{t: t, dest: filepath.Join(t.TempDir(), "xray"), stage: t.TempDir(), flash: 1 << 20, ram: 100 << 20}
	if withOld {
		if err := os.WriteFile(e.dest, []byte("OLD"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// opts builds Ensure's options against a fake release serving payload. The
// smoke hook records every path it is asked about and, for the core at dest,
// answers "runs" only when a core is there.
func (e *tightEnv) opts(base string) Options {
	return Options{
		Dest: e.dest, BaseURL: base, StageDir: e.stage, Force: true, Prefer: "vendored",
		free: func(p string) (int64, error) {
			if p == e.stage {
				return e.ram, nil
			}
			return e.flash, nil
		},
		inUse:  func(string) bool { return e.running },
		lowRAM: func() bool { return e.lowRAM },
		smoke: func(p string) error {
			e.smoked = append(e.smoked, p)
			if e.smokeErr != nil {
				if err := e.smokeErr(p); err != nil {
					return err
				}
			}
			if p == e.dest {
				_, err := os.Stat(p)
				return err
			}
			return nil
		},
	}
}

func (e *tightEnv) read() string {
	b, err := os.ReadFile(e.dest)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

func (e *tightEnv) noLeftovers() {
	e.t.Helper()
	if m, _ := filepath.Glob(e.dest + ".*.tmp"); len(m) != 0 {
		e.t.Errorf("temp files left next to the core: %v", m)
	}
	if ents, _ := os.ReadDir(e.stage); len(ents) != 0 {
		e.t.Errorf("the RAM staging directory was not cleaned up: %v", ents)
	}
}

func inDir(path, dir string) bool { return filepath.Dir(path) == dir }

func TestInstallTight_ReplacesTheCoreWithoutHoldingTwo(t *testing.T) {
	e := newTightEnv(t, true)
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")

	var flashWhenStaged, flashWhenWritten string
	opts := e.opts(base)
	inner := opts.smoke
	opts.smoke = func(p string) error {
		switch {
		case inDir(filepath.Dir(p), e.stage) || strings.HasPrefix(p, e.stage):
			flashWhenStaged = e.read() // the first smoke test: in RAM, the old core still in place
		case p != e.dest:
			flashWhenWritten = e.read() // the second: the new core on flash, the old already gone
		}
		return inner(p)
	}

	src, err := Ensure(context.Background(), opts)
	if err != nil || src != "vendored" {
		t.Fatalf("Ensure = (%q, %v), want (vendored, nil)", src, err)
	}
	if flashWhenStaged != "OLD" {
		t.Errorf("when the download was tested in RAM the flash held %q, want the old core still there", flashWhenStaged)
	}
	if !strings.HasPrefix(flashWhenWritten, "<") {
		t.Errorf("when the new core was tested on flash the old was still there (%q): flash would have held both", flashWhenWritten)
	}
	if got := e.read(); got != "NEW-CORE" {
		t.Errorf("core = %q, want the downloaded one", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(e.dest); fi.Mode().Perm()&0o100 == 0 {
			t.Errorf("the new core is not executable: %v", fi.Mode())
		}
	}
	e.noLeftovers()
}

func TestInstallTight_FirstInstallNeedsNoBackupAndNoOldCore(t *testing.T) {
	e := newTightEnv(t, false)
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	opts := e.opts(base)
	opts.Force = false // nothing runs at dest, so Ensure installs

	src, err := Ensure(context.Background(), opts)
	if err != nil || src != "vendored" {
		t.Fatalf("Ensure = (%q, %v), want (vendored, nil)", src, err)
	}
	if got := e.read(); got != "NEW-CORE" {
		t.Errorf("core = %q", got)
	}
	e.noLeftovers()
}

func TestInstallTight_ARunningCoreIsLeftAloneAndReported(t *testing.T) {
	e := newTightEnv(t, true)
	e.running = true
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	opts := e.opts(base)
	opts.opkg = func(context.Context) error {
		t.Fatal("opkg's core is bigger still: no fallback on a tight router")
		return nil
	}
	opts.Prefer = "" // the default, which would otherwise fall back to opkg

	_, err := Ensure(context.Background(), opts)
	var tight *FlashTightError
	if !errors.As(err, &tight) || !tight.InUse || tight.RAMFull {
		t.Fatalf("err = %v, want a FlashTightError with InUse", err)
	}
	if !strings.Contains(err.Error(), "stop the keenetic-xray service") {
		t.Errorf("the message must say how to get out: %v", err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want it untouched", got)
	}
	e.noLeftovers()
}

// The download takes minutes on a slow line, and the watchdog looks every two. The
// xray of a daemon that it starts keeps the space of the old core: removed then, it
// frees nothing, the new one cannot be written nor the old one put back
// (2026-12-26, a router left with no core at all).
func TestInstallTight_AnXrayStartedDuringTheDownloadKeepsTheOldCore(t *testing.T) {
	e := newTightEnv(t, true)
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	opts := e.opts(base)
	inner := opts.smoke
	opts.smoke = func(p string) error {
		if strings.HasPrefix(p, e.stage) {
			e.running = true
		}
		return inner(p)
	}
	_, err := Ensure(context.Background(), opts)
	var tight *FlashTightError
	if !errors.As(err, &tight) || !tight.InUse {
		t.Fatalf("err = %v, want a FlashTightError with InUse", err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want the old one still there", got)
	}
	e.noLeftovers()
}

// A core that does not fit even in place of the old one is refused before anybody
// stops xray for it: it says so, not that xray is in the way.
func TestInstallTight_ACoreThatCannotFitIsRefusedFirst(t *testing.T) {
	big := strings.Repeat("N", 300<<10)
	for _, tc := range []struct {
		name  string
		old   int   // size of the installed core, 0 for none
		flash int64 // free
		fits  bool
	}{
		{"no core, no room", 0, 700 << 10, false},
		{"no core, just enough", 0, 812 << 10, true},
		{"the old one is too small a place", 100 << 10, 600 << 10, false},
		{"the old one makes the room", 200 << 10, 612 << 10, true},
		{"an update of the same size where next to nothing is free", 300 << 10, 1 << 10, true},
		{"a bigger one there", 299 << 10, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTightEnv(t, tc.old > 0)
			if tc.old > 0 {
				if err := os.WriteFile(e.dest, []byte(strings.Repeat("O", tc.old)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			before := e.read()
			e.flash, e.ram = tc.flash, 100<<20
			e.running = tc.old > 0 && !tc.fits // no reason to stop it
			base, _ := fakeRelease(t, DefaultTag, big)
			opts := e.opts(base)
			opts.Prefer = ""
			opts.opkg = func(context.Context) error { t.Fatal("opkg's core is bigger still"); return nil }

			_, err := Ensure(context.Background(), opts)
			if tc.fits {
				if err != nil || e.read() != big {
					t.Errorf("err = %v, want it installed", err)
				}
				return
			}
			var tight *FlashTightError
			if !errors.As(err, &tight) || !tight.TooBig || tight.InUse || tight.RAMFull {
				t.Fatalf("err = %v, want a FlashTightError with TooBig", err)
			}
			if want := tc.flash + int64(tc.old); tight.Free != want || tight.Need < int64(len(big)) {
				t.Errorf("Free = %d, Need = %d, want what can be had (%d) and more than the core", tight.Free, tight.Need, want)
			}
			if e.read() != before {
				t.Error("the installed core was touched")
			}
			e.noLeftovers()
		})
	}
}

// Where nobody has named a build, the full one gives way to one that fits -- and
// 2 MB have to stay free as long as there is a smaller one to go to.
func TestEnsure_TakesTheBiggestBuildThatFits(t *testing.T) {
	banner := map[string]string{"": fullBanner, FlavorLite: liteBanner, FlavorSuperlite: superliteBanner}
	both := []string{FlavorLite, FlavorSuperlite}
	for _, tc := range []struct {
		name    string
		smaller []string
		flavor  string
		running bool
		flash   int64
		want    string // the flavor installed
		steps   []string
		fails   bool
	}{
		{"room for the full one", both, "", false, 3 << 20, "", nil, false},
		{"down to the last", both, "", false, 1 << 20, FlavorSuperlite, both, false},
		{"superlite cannot serve", []string{FlavorLite}, "", false, 1 << 20, FlavorLite, []string{FlavorLite}, false},
		{"nothing fits", both, "", false, 100 << 10, "", both, true},
		{"named: that one or none", both, FlavorLite, false, 100 << 10, "", nil, true},
		{"a core that runs is not traded for a smaller one", both, "", true, 0, "", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTightEnv(t, tc.running)
			e.flash = tc.flash
			base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
			opts := e.opts(base)
			taken, steps := tc.flavor, []string(nil)
			opts.Force, opts.Prefer, opts.Flavor, opts.Smaller = tc.running, "", tc.flavor, tc.smaller
			opts.opkg = func(context.Context) error { t.Fatal("opkg's core is bigger still"); return nil }
			opts.version = func(string) (string, error) { return banner[taken], nil }
			opts.Instead = func(flavor string, why *FlashTightError) {
				if !why.TooBig {
					t.Errorf("a step down to %s for another reason: %v", flavor, why)
				}
				taken = flavor
				steps = append(steps, flavor)
			}

			src, err := Ensure(context.Background(), opts)
			if !slices.Equal(steps, tc.steps) {
				t.Errorf("steps = %v, want %v", steps, tc.steps)
			}
			if tc.fails {
				var tight *FlashTightError
				if !errors.As(err, &tight) || !tight.TooBig {
					t.Errorf("err = %v, want a FlashTightError with TooBig", err)
				}
				return
			}
			if err != nil || src != "vendored" || taken != tc.want || e.read() != "NEW-CORE" {
				t.Errorf("Ensure = (%q, %v) with %q in place, want %q", src, err, taken, tc.want)
			}
		})
	}
}

func TestInstallTight_NoRoomInRAMEither(t *testing.T) {
	e := newTightEnv(t, true)
	e.ram = 1 << 20 // below the download plus headroom
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	opts := e.opts(base)
	opts.opkg = func(context.Context) error { t.Fatal("no opkg fallback"); return nil }
	opts.Prefer = ""

	_, err := Ensure(context.Background(), opts)
	var tight *FlashTightError
	if !errors.As(err, &tight) || !tight.RAMFull || tight.InUse {
		t.Fatalf("err = %v, want a FlashTightError with RAMFull", err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want it untouched", got)
	}
	e.noLeftovers()
}

func TestInstallTight_AFailedWriteRestoresTheOldCore(t *testing.T) {
	e := newTightEnv(t, true)
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	e.smokeErr = func(p string) error { // the copy on flash does not run
		if p != e.dest && !strings.HasPrefix(p, e.stage) {
			return fmt.Errorf("exec format error")
		}
		return nil
	}
	_, err := Ensure(context.Background(), e.opts(base))
	if err == nil || !strings.Contains(err.Error(), "old one was put back") {
		t.Fatalf("err = %v, want the failure to say the old core was put back", err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want the old one back", got)
	}
	e.noLeftovers()
}

func TestInstallTight_WithoutRoomForABackupTheLossIsSaid(t *testing.T) {
	e := newTightEnv(t, true)
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	e.ram = int64(len("NEW-CORE")) + ramHeadroom // room to stage, none for a copy of the old
	e.smokeErr = func(p string) error {
		if p != e.dest && !strings.HasPrefix(p, e.stage) {
			return fmt.Errorf("exec format error")
		}
		return nil
	}
	_, err := Ensure(context.Background(), e.opts(base))
	if err == nil || !strings.Contains(err.Error(), "old core was removed") || !strings.Contains(err.Error(), "ensure-xray-core") {
		t.Fatalf("err = %v, want it to say the old core is gone and how to recover", err)
	}
	if _, statErr := os.Stat(e.dest); !os.IsNotExist(statErr) {
		t.Errorf("a core that does not run was left in place (stat err %v)", statErr)
	}
	e.noLeftovers()
}

func TestInstallTight_ABadChecksumTouchesNothing(t *testing.T) {
	e := newTightEnv(t, true)
	asset := fmt.Sprintf("xray-%s-linux-%s", DefaultTag, runtime.GOARCH)
	mux := http.NewServeMux()
	mux.HandleFunc("/"+DefaultTag+"/"+asset, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "NEW-CORE") })
	mux.HandleFunc("/"+DefaultTag+"/"+asset+".sha256", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", strings.Repeat("a", 64), asset)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	_, err := Ensure(context.Background(), e.opts(srv.URL))
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v, want the checksum mismatch", err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want it untouched", got)
	}
	e.noLeftovers()
}

func TestInstallTight_TheWrongFlavorIsRefusedBeforeAnythingChanges(t *testing.T) {
	e := newTightEnv(t, true)
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	opts := e.opts(base)
	opts.Flavor = FlavorLite
	opts.version = func(string) (string, error) { return fullBanner, nil }

	_, err := Ensure(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "not the lite one") {
		t.Fatalf("err = %v, want the wrong build named", err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want it untouched", got)
	}
	e.noLeftovers()
}

// The tight route is only for a tight router: with room, the old behaviour --
// the new core written next to the old one and renamed over it -- is kept.
func TestInstall_RoomOnFlashKeepsTheRenameOver(t *testing.T) {
	e := newTightEnv(t, true)
	e.flash = 500 << 20
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	opts := e.opts(base)
	var oldDuringSmoke string
	inner := opts.smoke
	opts.smoke = func(p string) error {
		if p != e.dest {
			oldDuringSmoke = e.read()
		}
		return inner(p)
	}
	if _, err := Ensure(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if oldDuringSmoke != "OLD" {
		t.Errorf("the new core was tested while the flash held %q, want the old core still in place", oldDuringSmoke)
	}
	if got := e.read(); got != "NEW-CORE" {
		t.Errorf("core = %q", got)
	}
	for _, p := range e.smoked {
		if strings.HasPrefix(p, e.stage) {
			t.Errorf("a roomy flash must not stage in RAM, but %s was tested", p)
		}
	}
	e.noLeftovers()
}

func TestAssetSize(t *testing.T) {
	if got := assetSize(7 << 20); got != 7<<20 {
		t.Errorf("assetSize(7MiB) = %d", got)
	}
	for _, unknown := range []int64{-1, 0} {
		if got := assetSize(unknown); got != assumedAssetBytes {
			t.Errorf("assetSize(%d) = %d, want the stand-in %d", unknown, got, assumedAssetBytes)
		}
	}
}

func TestFlashTightError_Messages(t *testing.T) {
	base := FlashTightError{Dir: "/opt/sbin", Free: 3 << 20, Need: 10 << 20, RAMFree: 1 << 20}
	inUse := base
	inUse.InUse = true
	ram := base
	ram.RAMFull = true
	big := base
	big.TooBig = true
	for _, tc := range []struct {
		name string
		err  *FlashTightError
		want []string
	}{
		{"plain", &base, []string{"/opt/sbin", "3.0 MB free", "10.0 MB needed"}},
		{"in use", &inUse, []string{"xray is running", "stop the keenetic-xray service", "ensure-xray-core"}},
		{"ram full", &ram, []string{"stage the download in RAM", "1.0 MB free"}},
		{"too big", &big, []string{"does not fit in /opt/sbin", "needs 10.0 MB", "no more than 3.0 MB", "--flavor=superlite"}},
	} {
		msg := tc.err.Error()
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: %q lacks %q", tc.name, msg, w)
			}
		}
	}
}

func TestPutFile_ReadsBackWhatTheFlashHolds(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "out", "xray")
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}

	readBack = func(string) (string, error) { return strings.Repeat("0", 64), nil }
	err := putFile(src, false, dest, nil)
	readBack = fileSHA256
	if err == nil || !strings.Contains(err.Error(), "reads back") {
		t.Errorf("err = %v, want the read-back mismatch", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Error("a file that reads back wrong must not be put in place")
	}
	if m, _ := filepath.Glob(dest + ".*.tmp"); len(m) != 0 {
		t.Errorf("temp file left behind: %v", m)
	}

	if err := putFile(src, false, dest, func(string) error { return nil }); err != nil {
		t.Fatalf("putFile: %v", err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "payload" {
		t.Errorf("dest = %q", b)
	}
}

func TestExecutableInUse(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !executableInUse(self) {
		t.Errorf("the running test binary %s was not found in /proc", self)
	}
	idle := filepath.Join(t.TempDir(), "idle")
	if err := os.WriteFile(idle, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if executableInUse(idle) {
		t.Error("a file nobody runs was reported as in use")
	}
}

func TestInstallTight_AStagedCoreThatDoesNotRunIsRefusedBeforeTheOldOneGoes(t *testing.T) {
	e := newTightEnv(t, true)
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	e.smokeErr = func(p string) error {
		if strings.HasPrefix(p, e.stage) {
			return fmt.Errorf("permission denied")
		}
		return nil
	}
	_, err := Ensure(context.Background(), e.opts(base))
	if err == nil || !strings.Contains(err.Error(), "does not run from") {
		t.Fatalf("err = %v, want the staged core refused", err)
	}
	if got := e.read(); got != "OLD" {
		t.Errorf("core = %q, want it untouched: nothing may be removed before the new one is known to run", got)
	}
	e.noLeftovers()
}

func TestInstallTight_AFirstInstallWithNoRoomInRAMDoesNotFallBackToOpkg(t *testing.T) {
	e := newTightEnv(t, false) // nothing installed, so nothing "runs"
	e.ram = 1 << 20
	base, _ := fakeRelease(t, DefaultTag, "NEW-CORE")
	opts := e.opts(base)
	opts.Force, opts.Prefer = false, ""
	opts.opkg = func(context.Context) error { t.Fatal("opkg's core is bigger still"); return nil }

	_, err := Ensure(context.Background(), opts)
	var tight *FlashTightError
	if !errors.As(err, &tight) || !tight.RAMFull {
		t.Fatalf("err = %v, want a FlashTightError with RAMFull", err)
	}
}

func TestSyncDir_IsBestEffort(t *testing.T) {
	syncDir(t.TempDir())                        // an existing directory
	syncDir(filepath.Join(t.TempDir(), "nope")) // a missing one must not panic or fail
}
