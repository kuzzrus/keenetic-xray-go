package xraycore

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const packedCore = "\x7fELF.UPX!.NEW"

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// bothForms is a release that has the core packed and, unless raw is "", as raw.gz
// too. asked are the files that were downloaded from it, by their ending.
func bothForms(t *testing.T, packed, raw string) (base string, asked *[]string) {
	t.Helper()
	name := fmt.Sprintf("xray-%s-linux-%s", DefaultTag, runtime.GOARCH)
	files := map[string][]byte{"": []byte(packed)}
	if raw != "" {
		files[".gz"] = gzipped(t, raw)
	}
	asked = new([]string)
	sums := ""
	mux := http.NewServeMux()
	for ext, data := range files {
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name+ext)
		mux.HandleFunc("/"+DefaultTag+"/"+name+ext, func(w http.ResponseWriter, _ *http.Request) {
			*asked = append(*asked, ext)
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			_, _ = w.Write(data)
		})
	}
	mux.HandleFunc("/"+DefaultTag+"/"+name+".sha256", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, sums) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, asked
}

// programLike is n kB that compress to a third, as a program does.
func programLike(n int) string {
	var b strings.Builder
	rnd, block := rand.New(rand.NewSource(1)), make([]byte, 1<<10)
	for b.Len() < n<<10 {
		rnd.Read(block)
		b.WriteString(strings.Repeat(string(block), 3))
	}
	return b.String()
}

func TestEnsure_LowRAM(t *testing.T) {
	banner := func(string) (string, error) {
		return strings.Replace(fullBanner, "26.11.9", strings.TrimPrefix(DefaultTag, "v"), 1), nil
	}
	for _, tc := range []struct {
		name   string
		old    string // the core that runs there, "" for none
		raw    string // what the release has unpacked, "" for nothing
		lowRAM bool
		force  bool
		src    string
		core   string // what is there afterwards
		asked  []string
	}{
		{"a first install", "", "RAW", true, false, "vendored", "RAW", []string{".gz"}},
		{"a release that has it packed only", "", "", true, false, "vendored", packedCore, []string{""}},
		{"RAM enough", "", "RAW", false, false, "vendored", packedCore, []string{""}},
		{"the right core, but packed", "UPX! OLD", "RAW", true, false, "vendored", "RAW", []string{".gz"}},
		{"the same with RAM enough", "UPX! OLD", "RAW", false, false, "existing", "UPX! OLD", nil},
		{"packed, and there is no other", "UPX! OLD", "", true, false, "existing", "UPX! OLD", nil},
		{"unpacked already", "OLD", "RAW", true, false, "existing", "OLD", nil},
		{"asked for again", "OLD", "RAW", true, true, "vendored", "RAW", []string{".gz"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTightEnv(t, false)
			e.flash, e.lowRAM = 500<<20, tc.lowRAM
			if tc.old != "" {
				if err := os.WriteFile(e.dest, []byte(tc.old), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			base, asked := bothForms(t, packedCore, tc.raw)
			opts := e.opts(base)
			opts.Prefer, opts.Force, opts.version = "", tc.force, banner

			src, err := Ensure(context.Background(), opts)
			if err != nil || src != tc.src || e.read() != tc.core || !slices.Equal(*asked, tc.asked) {
				t.Errorf("Ensure = (%q, %v) with %q in place and %q downloaded, want %q, %q and %q", src, err, e.read(), *asked, tc.src, tc.core, tc.asked)
			}
			e.noLeftovers()
		})
	}
}

// opkg's core asks for 33 MB in one piece before it runs.
func TestEnsure_LowRAMNeverTakesOpkgsCore(t *testing.T) {
	e := newTightEnv(t, false)
	e.flash, e.lowRAM = 500<<20, true
	opts := e.opts("http://127.0.0.1:1") // nobody there
	opts.Prefer, opts.Force = "", false
	opts.opkg = func(context.Context) error { t.Error("opkg was asked for its core"); return nil }
	if _, err := Ensure(context.Background(), opts); err == nil {
		t.Error("no error, and no core either")
	}
	opts.Prefer = "entware" // said so by the operator
	asked := false
	opts.opkg = func(context.Context) error { asked = true; return os.WriteFile(e.dest, []byte("OPKG"), 0o755) }
	if src, err := Ensure(context.Background(), opts); err != nil || src != "entware" || !asked {
		t.Errorf("Ensure = (%q, %v), want opkg's core", src, err)
	}
}

// What goes in when the flash is tight. The core is 900 kB, taken for 1016 by its
// .gz: this flash does not compress.
func TestEnsure_LowRAMOnATightFlash(t *testing.T) {
	raw := programLike(900)
	const plenty = 100 << 20 // of RAM
	for _, tc := range []struct {
		name    string
		old     bool
		flash   int64
		ram     int64
		smaller []string
		want    string
		steps   []string
	}{
		{"unpacked, with room to spare", false, 3200 << 10, plenty, nil, raw, nil},
		{"no such room: packed", false, 3000 << 10, plenty, nil, packedCore, nil},
		{"the smallest one packed", false, 3000 << 10, plenty, []string{FlavorLite, FlavorSuperlite}, packedCore, []string{FlavorLite, FlavorSuperlite}},
		{"in place of the old one", true, 2500 << 10, plenty, nil, raw, nil},
		{"no RAM for a copy of the old one: packed", true, 2500 << 10, ramHeadroom + 450<<10, nil, packedCore, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTightEnv(t, false)
			e.flash, e.ram, e.lowRAM = tc.flash, tc.ram, true
			if tc.old {
				if err := os.WriteFile(e.dest, []byte(raw), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			base, _ := bothForms(t, packedCore, raw)
			opts := e.opts(base)
			opts.Prefer, opts.Force, opts.Smaller = "", tc.old, tc.smaller
			opts.opkg = func(context.Context) error { t.Error("opkg was asked for its core"); return nil }
			opts.version = func(string) (string, error) { return "", errors.New("unreadable") }
			var steps []string
			opts.Instead = func(flavor string, _ *FlashTightError) { steps = append(steps, flavor) }

			src, err := Ensure(context.Background(), opts)
			if err != nil || src != "vendored" || !slices.Equal(steps, tc.steps) {
				t.Fatalf("Ensure = (%q, %v) by way of %q, want it installed by way of %q", src, err, steps, tc.steps)
			}
			if got := e.read(); got != tc.want {
				t.Errorf("%d bytes are in place, want %d", len(got), len(tc.want))
			}
			e.noLeftovers()
		})
	}
}

// An unpacked core cannot be tried in RAM. One that turns out not to run has cost
// the old one its place by then, so that has to come back.
func TestInstallTight_AnUnpackedCoreThatDoesNotRunBringsTheOldOneBack(t *testing.T) {
	for _, old := range []string{"NOT PACKED " + programLike(9), "UPX! " + programLike(9)} {
		e := newTightEnv(t, false)
		e.flash, e.lowRAM = flashHeadroom, true
		if err := os.WriteFile(e.dest, []byte(old), 0o755); err != nil {
			t.Fatal(err)
		}
		tried := false
		e.smokeErr = func(p string) error {
			if p != e.dest {
				tried = true
				return errors.New("exec format error")
			}
			return nil
		}
		base, _ := bothForms(t, packedCore, "RAW")
		_, err := Ensure(context.Background(), e.opts(base))
		if err == nil || !strings.Contains(err.Error(), "old one was put back") || !strings.Contains(err.Error(), "exec format error") {
			t.Errorf("err = %v, want what happened and that the old core is back", err)
		}
		if got := e.read(); got != old || !tried {
			t.Errorf("%d bytes are in place (the new core tried: %v), want the %d of the old one", len(got), tried, len(old))
		}
		e.noLeftovers()
	}
}

// An unpacked core is tried where the old one was, and the old one is gone by
// then: whoever compares the two is told while it is still there, and a new core
// that is refused after that gives the place back.
func TestInstallTight_TheInstalledCoreIsAskedBeforeItGoes(t *testing.T) {
	e := newTightEnv(t, false)
	e.flash, e.lowRAM = flashHeadroom, true
	old := "UPX! " + programLike(9)
	if err := os.WriteFile(e.dest, []byte(old), 0o755); err != nil {
		t.Fatal(err)
	}
	base, _ := bothForms(t, packedCore, "RAW")
	opts := e.opts(base)
	var there []string
	opts.BeforeRemoval = func() error { there = append(there, e.read()); return nil }
	opts.Accepts = func(string) error {
		if len(there) == 0 {
			t.Error("the new core was asked before the installed one could be")
		}
		return errors.New("unknown outbound setting")
	}
	_, err := Ensure(context.Background(), opts)
	var refused *ConfigRefusedError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "old one was put back") {
		t.Errorf("err = %v, want the refusal and that the old core is back", err)
	}
	if len(there) != 1 || there[0] != old {
		t.Errorf("the installed core was there %d times when asked about, want once and whole", len(there))
	}
	if got := e.read(); got != old {
		t.Errorf("%d bytes are in place, want the %d of the old core", len(got), len(old))
	}
	e.noLeftovers()
}

func TestInstallTight_InconclusiveCheckKeepsOldCore(t *testing.T) {
	for _, before := range []bool{true, false} {
		e := newTightEnv(t, false)
		e.flash, e.lowRAM = flashHeadroom, true
		old := "UPX! " + programLike(9)
		if err := os.WriteFile(e.dest, []byte(old), 0o755); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(e.dest)
		if err != nil {
			t.Fatal(err)
		}
		base, _ := bothForms(t, packedCore, "RAW")
		opts := e.opts(base)
		timeout := fmt.Errorf("%w: %w", ErrCheckInconclusive, context.DeadlineExceeded)
		opts.BeforeRemoval = func() error {
			if before {
				return timeout
			}
			return nil
		}
		opts.Accepts = func(string) error {
			if before {
				t.Fatal("old core removed despite inconclusive check")
			}
			return timeout
		}
		_, err = Ensure(context.Background(), opts)
		var refused *ConfigRefusedError
		if !errors.Is(err, context.DeadlineExceeded) || errors.As(err, &refused) {
			t.Fatalf("before=%v: got %v, want an inconclusive check", before, err)
		}
		now, err := os.Stat(e.dest)
		if err != nil || e.read() != old || (before && !os.SameFile(info, now)) {
			t.Fatalf("before=%v: old core lost or unnecessarily replaced: %v", before, err)
		}
		e.noLeftovers()
	}
}

// Out of time, nothing can be found out about the new core once the old one is
// gone: the old one stays, as it does where the flash has room for both.
func TestInstallTight_OutOfTimeKeepsTheInstalledCore(t *testing.T) {
	for _, lowRAM := range []bool{true, false} {
		e := newTightEnv(t, false)
		e.flash, e.lowRAM = flashHeadroom, lowRAM
		old := "UPX! " + programLike(9)
		if err := os.WriteFile(e.dest, []byte(old), 0o755); err != nil {
			t.Fatal(err)
		}
		base, _ := bothForms(t, packedCore, "RAW")
		ctx, cancel := context.WithCancel(context.Background())
		opts := e.opts(base)
		opts.BeforeRemoval = func() error { cancel(); return nil } // asking the old core took what was left
		opts.Accepts = func(string) error { cancel(); return nil } // or asking the new one did
		_, err := Ensure(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), "ran out of time") {
			t.Errorf("low RAM %v: err = %v, want the time to be named", lowRAM, err)
		}
		if got := e.read(); got != old {
			t.Errorf("low RAM %v: %d bytes are in place, want the %d of the old core", lowRAM, len(got), len(old))
		}
		e.noLeftovers()
		cancel()
	}
}

func TestInstall_ABrokenUnpackedDownloadIsRefused(t *testing.T) {
	name := fmt.Sprintf("xray-%s-linux-%s", DefaultTag, runtime.GOARCH)
	good := gzipped(t, "RAW")
	for what, data := range map[string][]byte{
		"another file":    gzipped(t, "SOMETHING ELSE"),
		"cut short":       good[:len(good)-5],
		"with more to it": append(slices.Clone(good), gzipped(t, "MORE")...),
		"not gzipped":     []byte("RAW"),
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sha256") {
				fmt.Fprintf(w, "%x  %s.gz\n", sha256.Sum256(good), name)
				return
			}
			_, _ = w.Write(data)
		}))
		for _, flash := range []int64{500 << 20, 1 << 20} { // the usual way and the tight one
			e := newTightEnv(t, true)
			e.flash, e.lowRAM = flash, true
			if _, err := Ensure(context.Background(), e.opts(srv.URL)); err == nil || e.read() != "OLD" {
				t.Errorf("%s: err = %v, core = %q, want it refused", what, err, e.read())
			}
			e.noLeftovers()
		}
		srv.Close()
	}
}

func TestOnFlash(t *testing.T) {
	a := &asset{resp: &http.Response{ContentLength: 6794558}} // lite v26.12.22 for mipsle
	if got := a.onFlash(true); got != 6794558 {
		t.Errorf("packed: %d", got)
	}
	a.unpacked = true
	// 20.8 MB, of which UBIFS made 8464 kB
	if got := a.onFlash(true); got < 8464<<10 || got > 9<<20 {
		t.Errorf("unpacked, on a flash that compresses: %d", got)
	}
	if got := a.onFlash(false); got < 20775067 || got > 23<<20 {
		t.Errorf("unpacked, on one that does not: %d", got)
	}
}

func TestKilled(t *testing.T) {
	if killed(errors.New("exec format error")) || killed(nil) || !killed(&os.PathError{Err: syscall.ENOMEM}) {
		t.Error("an error that is no exit")
	}
	if runtime.GOOS == "windows" {
		t.Skip("needs signals")
	}
	for script, want := range map[string]bool{
		"kill -SEGV $$": true, "kill -KILL $$": true, "exit 127": true,
		"kill -ILL $$": false, "exit 1": false, "exit 2": false,
	} {
		if got := killed(exec.Command("sh", "-c", script).Run()); got != want {
			t.Errorf("%s: %v, want %v", script, got, want)
		}
	}
}

func TestEnsure_ACoreKilledAtItsStartIsAMatterOfMemory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs signals")
	}
	e := newTightEnv(t, false)
	e.flash = 500 << 20
	base, _ := bothForms(t, packedCore, "")
	opts := e.opts(base)
	opts.smoke = func(string) error { return exec.Command("sh", "-c", "kill -SEGV $$").Run() }
	_, err := Ensure(context.Background(), opts)
	var noMemory *NoMemoryError
	if !errors.As(err, &noMemory) || !strings.Contains(err.Error(), "too little RAM") {
		t.Errorf("err = %v, want a NoMemoryError", err)
	}
	if m, _ := filepath.Glob(e.dest + "*"); len(m) != 0 {
		t.Errorf("left on the flash: %v", m)
	}
}
