package main

import (
	"context"
	"fmt"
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
	"github.com/kuzzrus/keenetic-xray-go/internal/l7sni/l7snitest"
)

func ip4(a [4]byte) string { return net.IP(a[:]).String() }

func flowTo(dst [4]byte, sport uint) classifier.Flow {
	return classifier.Flow{L4Proto: 6, Proto: "tcp", Src: ip4(testClient), Dst: ip4(dst), SPort: sport, DPort: 443}
}

func TestHostNames(t *testing.T) {
	h, now := newHostNames(), time.Now()
	other := [4]byte{93, 184, 216, 35}
	want := func(f classifier.Flow, name string, sure bool) {
		t.Helper()
		if got, gotSure := h.of(f); got != name || gotSure != sure {
			t.Errorf("of(%s:%d) = %q, %v, want %q, %v", f.Dst, f.SPort, got, gotSure, name, sure)
		}
	}
	want(flowTo(testServer, 1), "", false)

	for i := range hostNamesPerAddress {
		h.saw(testClient, testServer, uint16(1+i), fmt.Sprintf("site%d.example", i+1), now)
	}
	latest := fmt.Sprintf("site%d.example", hostNamesPerAddress)
	want(flowTo(testServer, 1), "site1.example", true) // its own name
	want(flowTo(testServer, 99), latest, false)
	want(flowTo(other, 1), "", false)
	elsewhere := flowTo(testServer, 1)
	elsewhere.Src = "192.168.1.6"
	want(elsewhere, latest, false) // another client's port 1

	h.saw(testClient, testServer, 50, "new.example", now)
	want(flowTo(testServer, 1), "new.example", false) // pushed out by the latest ones

	h.saw(testClient, other, 7, "old.example", now.Add(-hostNamesKeep-time.Minute))
	want(flowTo(other, 7), "old.example", true) // the connection may be as old as that
	want(flowTo(other, 8), "", false)
}

func TestHostNames_StaySmall(t *testing.T) {
	h, now := newHostNames(), time.Now()
	addr := func(i int) [4]byte { return [4]byte{93, 184, byte(i >> 8), byte(i)} }
	for i := range hostNamesAddresses {
		h.saw(testClient, addr(i), 1, "site.example", now.Add(time.Duration(i)*time.Millisecond))
	}
	h.saw(testClient, addr(0), 1, "again.example", now.Add(time.Minute))
	h.saw(testClient, addr(5000), 1, "new.example", now.Add(time.Minute))
	if len(h.seen) != hostNamesAddresses {
		t.Errorf("%d addresses, want no more than %d", len(h.seen), hostNamesAddresses)
	}
	for i, want := range map[int]bool{0: true, 1: false, 2: true, 5000: true} {
		if _, got := h.seen[ip4(addr(i))]; got != want {
			t.Errorf("address %d is known: %v, want %v -- the one not seen for longest has to go", i, got, want)
		}
	}
	h.saw(testClient, addr(6000), 1, "later.example", now.Add(2*hostNamesKeep))
	if len(h.seen) != 1 {
		t.Errorf("%d addresses, want the old ones gone", len(h.seen))
	}
}

// The names come from the L7 capture, whatever it does with them otherwise.
func TestHandler_RemembersNamesForTheDirectChecks(t *testing.T) {
	r := newRig(t)
	r.h.names = newHostNames()
	r.h.now = time.Now
	r.feed(clientHelloPacket("tls.example", 443), tcpSnap())
	if name, sure := r.h.names.of(flowTo(testServer, 54321)); name != "tls.example" || !sure {
		t.Errorf("name = %q, %v after a TLS hello", name, sure)
	}
	r.feed(rawTCPv4(testClient, testServer, 54322, 80, 1, nil, []byte("GET / HTTP/1.1\r\nHost: http.example\r\n\r\n")), tcpSnap())
	if name, sure := r.h.names.of(flowTo(testServer, 54322)); name != "http.example" || !sure {
		t.Errorf("name = %q, %v after an HTTP request", name, sure)
	}
	r.feed(quicPacket(l7snitest.RFC9001ClientInitial()), quicSnap(config.L7SNIQUICObserve))
	if name, sure := r.h.names.of(flowTo(testServer, 52000)); name != "example.com" || !sure {
		t.Errorf("name = %q, %v after a QUIC hello", name, sure)
	}
}

func TestDirectChecks_Settings(t *testing.T) {
	names := newHostNames()
	names.saw(testClient, testServer, 40000, "site.example", time.Now())
	d, cfg := newDirectChecks(names), config.Default()
	var cls classifier.Config
	d.settings(cfg, &cls)
	if cls.MaxChecks != maxDirectChecks || cls.WANAddr != directpath.LocalAddr() {
		t.Errorf("by default: %d checks from %q", cls.MaxChecks, cls.WANAddr)
	}
	if name, sure := cls.NameOf(flowTo(testServer, 40000)); name != "site.example" || !sure {
		t.Errorf("the classifier is told %q, %v about the name", name, sure)
	}
	cfg.AdaptiveRoute.DisableDirectCheck = true
	d.settings(cfg, &cls)
	if cls.MaxChecks != 0 || cls.WANAddr != "" {
		t.Errorf("switched off: %d checks from %q", cls.MaxChecks, cls.WANAddr)
	}
}

func TestDirectChecks_Start(t *testing.T) {
	d := newDirectChecks(newHostNames())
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
