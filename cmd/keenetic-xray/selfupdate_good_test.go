package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/selfupdate"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
)

// asRouter makes the test a router of one architecture, with a program of its
// own (packed by UPX or not) and a release whose checksums.txt is sums. It
// returns where the program is.
func asRouter(t *testing.T, arch string, packed bool, sums string) (program string) {
	t.Helper()
	head := make([]byte, 1024)
	copy(head, "\x7fELF")
	if packed {
		copy(head[236:], "UPX!")
	}
	program = filepath.Join(t.TempDir(), "keenetic-xray")
	if err := os.WriteFile(program, head, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEENETIC_XRAY_PROGRAM", program)
	origArch, origSums := packageArch, releaseChecksums
	packageArch = func() (string, error) { return arch, nil }
	releaseChecksums = func(context.Context, string) ([]byte, error) {
		if sums == "" {
			return nil, errors.New("no network in a test")
		}
		return []byte(sums), nil
	}
	t.Cleanup(func() { packageArch, releaseChecksums = origArch, origSums })
	return program
}

func quickWindow(t *testing.T) {
	t.Helper()
	w, p := postUpdateWindow, postUpdatePoll
	postUpdateWindow, postUpdatePoll = 40*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { postUpdateWindow, postUpdatePoll = w, p })
}

func running() string { return trimV(version.Version) }

// The version that came up is where a rollback goes from now on, in the very
// package that is installed: on a router with 128 MB of RAM, the unpacked one.
func TestWatchPostUpdate_NotesTheVersionThatCameUp(t *testing.T) {
	name := "keenetic-xray_" + running() + "-1_mipsel-3.4_unpacked.ipk"
	sum := strings.Repeat("feed", 16)
	asRouter(t, "mipsel-3.4", false, strings.Repeat("a", 64)+"  keenetic-xray_"+running()+"-1_mipsel-3.4.ipk\n"+sum+"  "+name+"\n")
	marker := filepath.Join(t.TempDir(), "self-update.json")
	if err := selfupdate.WriteMarker(marker, selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "mipsel-3.4", StartedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, marker, out, func(string, ...any) {})
	if ev, ok := drainOne(t, out); !ok || !strings.Contains(ev.Text, "✅") {
		t.Fatalf("want a ✅ confirmation, got %+v ok=%v", ev, ok)
	}
	g, ok := selfupdate.ReadGood(selfupdate.GoodPath(marker))
	if !ok || g.Version != running() || !strings.HasSuffix(g.IPKURL, "/"+name) || g.SHA256 != sum {
		t.Errorf("noted as working: %+v (there: %v), want %s with its sum", g, ok, name)
	}
}

// A version that did not come up is not where a rollback goes.
func TestWatchPostUpdate_AVersionThatDidNotComeUpIsNotNoted(t *testing.T) {
	quickWindow(t)
	asRouter(t, "mipsel-3.4", true, "")
	marker := filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(marker, selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "mipsel-3.4", StartedAt: time.Now(),
	})
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeFail, marker, out, func(string, ...any) {})
	if ev, ok := drainOne(t, out); !ok || !strings.Contains(ev.Text, "⚠️") || !strings.Contains(ev.Text, "Откат на 0.26.6") {
		t.Errorf("want a ⚠️ that says where the rollback goes, got %+v", ev)
	}
	if g, ok := selfupdate.ReadGood(selfupdate.GoodPath(marker)); ok {
		t.Errorf("a version that never came up was noted as working: %+v", g)
	}
}

// The installer failed before opkg replaced the program, and the daemon was
// restarted for some other reason: "reinstalled" would report an update that
// did not happen.
func TestWatchPostUpdate_NothingWasInstalled(t *testing.T) {
	program := asRouter(t, "aarch64-3.10", true, "")
	stamp := selfupdate.ProgramStamp(program)
	if stamp == "" {
		t.Skip("no telling one program from the next here")
	}
	marker := filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(marker, selfupdate.Marker{
		PrevVersion: running(), IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(), Program: stamp,
	})
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, marker, out, func(string, ...any) {})
	ev, ok := drainOne(t, out)
	if !ok || !strings.Contains(ev.Text, "⚠️") || !strings.Contains(ev.Text, "не состоялось") || strings.Contains(ev.Text, "завершена") {
		t.Errorf("want a ⚠️ that no update took place, got %+v", ev)
	}
	if _, present := selfupdate.ReadMarker(marker); present {
		t.Error("the marker of an update that did not happen is still there")
	}

	// The same restart after the program was replaced is a reinstall.
	if err := os.Remove(program); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("\x7fELF another file"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = selfupdate.WriteMarker(marker, selfupdate.Marker{
		PrevVersion: running(), IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(), Program: stamp,
	})
	out = make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, marker, out, func(string, ...any) {})
	if ev, ok := drainOne(t, out); !ok || !strings.Contains(ev.Text, "✅ переустановка") {
		t.Errorf("want the reinstall confirmed, got %+v", ev)
	}
}

// "Update" pressed again on a version whose own update did not come up: the
// same version is installed once more. It is watched like any update, and the
// way back stays at the version that worked -- the restart used to remove it.
func TestWatchPostUpdate_ReinstallOfAVersionNeverSeenWorking(t *testing.T) {
	quickWindow(t)
	asRouter(t, "aarch64-3.10", true, "")
	again := selfupdate.Marker{
		PrevVersion: "0.26.6", IPKURL: "https://h/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(),
		FromVersion: running(), Program: "what the program was before the reinstall",
	}

	marker := filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(marker, again)
	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeFail, marker, out, func(string, ...any) {})
	if ev, ok := drainOne(t, out); !ok || !strings.Contains(ev.Text, "⚠️") || !strings.Contains(ev.Text, "Откат на 0.26.6") {
		t.Errorf("still not up: want a ⚠️ with the rollback to 0.26.6, got %+v", ev)
	}
	if m, present := selfupdate.ReadMarker(marker); !present || m.PrevVersion != "0.26.6" {
		t.Errorf("the way back is gone: %+v (there: %v)", m, present)
	}

	marker = filepath.Join(t.TempDir(), "self-update.json")
	_ = selfupdate.WriteMarker(marker, again)
	out = make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probeOK, marker, out, func(string, ...any) {})
	if ev, ok := drainOne(t, out); !ok || !strings.Contains(ev.Text, "✅ переустановка "+running()) || !strings.Contains(ev.Text, "в эфире") {
		t.Errorf("up this time: want it confirmed by the probe, got %+v", ev)
	}
	if g, ok := selfupdate.ReadGood(selfupdate.GoodPath(marker)); !ok || g.Version != running() {
		t.Errorf("the version that came up is not noted: %+v", g)
	}
}

// A router that was installed by hand, or by a version that kept no such note,
// learns where its way back is the first time it is up -- quietly, and once.
func TestWatchPostUpdate_NoMarker_NotesAWorkingVersionOnce(t *testing.T) {
	asRouter(t, "aarch64-3.10", true, "")
	marker := filepath.Join(t.TempDir(), "self-update.json")
	probes := 0
	probe := func(context.Context) error { probes++; return nil }

	out := make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probe, marker, out, func(string, ...any) {})
	if ev, ok := <-out; ok {
		t.Errorf("no update, so nothing to say; got %+v", ev)
	}
	g, ok := selfupdate.ReadGood(selfupdate.GoodPath(marker))
	if !ok || g.Version != running() || g.IPKURL != selfupdate.IPKURL(running(), "aarch64-3.10") {
		t.Fatalf("noted: %+v (there: %v)", g, ok)
	}

	probes = 0
	out = make(chan botcontrol.Event, 1)
	watchPostUpdate(context.Background(), fixedState(failover.StateActivePrimary), probe, marker, out, func(string, ...any) {})
	if _, ok := <-out; ok || probes != 0 {
		t.Errorf("a version noted already was probed %d more times", probes)
	}
}
