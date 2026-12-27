package main

import (
	"context"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/directpath"
)

func ip4(a [4]byte) string { return net.IP(a[:]).String() }

func TestDirectChecks_Settings(t *testing.T) {
	d, cfg := newDirectChecks(), config.Default()
	var cls classifier.Config
	d.settings(cfg, &cls)
	if cls.MaxChecks != maxDirectChecks || cls.WANAddr != directpath.LocalAddr() {
		t.Errorf("by default: %d checks from %q", cls.MaxChecks, cls.WANAddr)
	}
	cfg.AdaptiveRoute.DisableDirectCheck = true
	d.settings(cfg, &cls)
	if cls.MaxChecks != 0 || cls.WANAddr != directpath.LocalAddr() {
		t.Errorf("switched off: %d checks from %q", cls.MaxChecks, cls.WANAddr)
	}
}

func TestDirectChecks_Start(t *testing.T) {
	d := newDirectChecks()
	var asked directpath.Target
	d.check = func(_ context.Context, t directpath.Target) directpath.Result {
		asked = t
		return directpath.Result{Verdict: directpath.Works, Name: t.Name}
	}
	a := classifier.Action{Kind: classifier.ActionCheckDirect, IP: ip4(testServer), Flow: flowTo(testServer, 40000), Name: "site.example", NameSure: true}
	d.start(context.Background(), a)
	select {
	case r := <-d.results:
		if r.Asked != a || r.Got.Verdict != directpath.Works {
			t.Errorf("result = %+v for %+v", r, a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no result")
	}
	if asked != (directpath.Target{IP: a.IP, Port: 443, Name: "site.example"}) {
		t.Errorf("checked %+v", asked)
	}

	// The daemon is stopping, and nobody reads the results any more.
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan bool)
	d.results = make(chan classifier.CheckResult)
	d.check = func(ctx context.Context, _ directpath.Target) directpath.Result {
		<-ctx.Done()
		close(stopped)
		return directpath.Result{}
	}
	d.start(ctx, a)
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("the check goes on after the daemon has stopped")
	}
}

func TestNoteDirectCheck(t *testing.T) {
	now := time.Now()
	base := hourCounts(now)
	result := func(reason string, v directpath.Verdict, name string) classifier.CheckResult {
		return classifier.CheckResult{
			Asked: classifier.Action{IP: "198.51.100.60", Reason: reason, Flow: flowTo(testServer, 1)},
			Got:   directpath.Result{Verdict: v, Detail: "details", Name: name, Took: 1234 * time.Millisecond},
		}
	}
	for _, c := range []struct {
		r    classifier.CheckResult
		want string
	}{
		{result(classifier.ReasonFrozen, directpath.Works, "site.example"), ""},
		{result(classifier.ReasonFrozen, directpath.Unknown, ""), ""},
		{result(classifier.ReasonFrozen, directpath.Frozen, "site.example"), "adaptive-route: tried 198.51.100.60 (site.example) directly, port 443: frozen, details [1.2s]"},
		{result(classifier.ReasonTCPStall, directpath.Works, ""), "adaptive-route: tried 198.51.100.60 directly, port 443: works, details [1.2s]"},
		{result(classifier.ReasonTCPStall, directpath.Unknown, ""), "adaptive-route: tried 198.51.100.60 directly, port 443: unknown, details [1.2s]"},
	} {
		if got := noteDirectCheck(c.r, now); got != c.want {
			t.Errorf("line = %q\nwant   %q", got, c.want)
		}
	}
	got := hourCounts(now)
	if checks, unclear := got.Of(adaptiveroute.EventCheck)-base.Of(adaptiveroute.EventCheck), got.Of(adaptiveroute.EventUnclear)-base.Of(adaptiveroute.EventUnclear); checks != 5 || unclear != 2 {
		t.Errorf("%d checks, %d unclear, want 5 and 2", checks, unclear)
	}
}

func TestTransportAdaptiveCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", path)
	// The daemon's other half, the bot's handler, has to hear of it, too.
	told := make(chan os.Signal, 2)
	if runtime.GOOS == "windows" { // no signals there
		t.Setenv("KEENETIC_XRAY_PID_FILE", filepath.Join(t.TempDir(), "none"))
	} else {
		writePIDFile(t, os.Getpid())
		withProcessName(t, func(int) string { return "keenetic-xray" })
		signal.Notify(told, syscall.SIGHUP)
		t.Cleanup(func() { signal.Stop(told) })
	}
	cfg := config.Default()
	for _, arg := range []string{"off", "on"} {
		if err := transportAdaptive(cfg, []string{"check", arg}); err != nil {
			t.Fatal(err)
		}
		saved, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if saved.AdaptiveRoute.DisableDirectCheck != (arg == "off") {
			t.Errorf("check %s saved DisableDirectCheck = %v", arg, saved.AdaptiveRoute.DisableDirectCheck)
		}
		if runtime.GOOS != "windows" {
			select {
			case <-told:
			case <-time.After(2 * time.Second):
				t.Errorf("check %s: the daemon was not told", arg)
			}
		}
	}
	for _, args := range [][]string{{"check"}, {"check", "maybe"}, {"check", "on", "off"}} {
		if err := transportAdaptive(cfg, args); err == nil {
			t.Errorf("%v should have errored", args)
		}
	}
}
