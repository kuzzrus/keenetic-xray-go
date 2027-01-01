package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/dnswatch"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
	"github.com/kuzzrus/keenetic-xray-go/internal/l7sni/l7snitest"
)

func flowTo(dst [4]byte, sport uint) classifier.Flow {
	return flowOf("tcp", testClient, dst, uint16(sport), 443)
}

func answer(name string, addrs ...string) dnswatch.Answer {
	return dnswatch.Answer{Client: flowTo(testServer, 1).Src, Name: name, Addrs: addrs}
}

func TestHostNames_Of(t *testing.T) {
	const (
		unknown = classifier.NameUnknown
		guess   = classifier.NameGuess
		told    = classifier.NameTold
		asked   = classifier.NameAsked
	)
	f := flowTo(testServer, 40000)
	type seen struct {
		ago time.Duration
		by  string // "" for a client that nobody knows
		as  string // asked for by a connection from port 40000 or another one, or told
		it  string
	}
	for _, c := range []struct {
		name string
		seen []seen // in that order
		want string
		from classifier.NameSource
	}{
		{"nothing", nil, "", unknown},
		{"told", []seen{{time.Millisecond, f.Src, "told", "a.example"}}, "a.example", told},
		{"told a while ago", []seen{{50 * time.Minute, f.Src, "told", "a.example"}}, "a.example", told},
		{"told too long ago", []seen{{70 * time.Minute, f.Src, "told", "a.example"}}, "", unknown},
		{"told over IPv6", []seen{{time.Millisecond, "", "told", "a.example"}}, "a.example", told},
		{"told to somebody else", []seen{{time.Millisecond, "192.168.1.99", "told", "a.example"}}, "a.example", guess},
		{"told of two, one of them now", []seen{{time.Minute, f.Src, "told", "a.example"}, {time.Millisecond, f.Src, "told", "b.example"}}, "b.example", told},
		{"told of one of the two again", []seen{{2 * time.Minute, f.Src, "told", "a.example"}, {time.Minute, f.Src, "told", "b.example"}, {time.Millisecond, f.Src, "told", "a.example"}}, "a.example", told},
		{"told of two now", []seen{{time.Second, f.Src, "told", "a.example"}, {time.Millisecond, f.Src, "told", "b.example"}}, "b.example", guess},
		{"told of two a while ago", []seen{{2 * time.Minute, f.Src, "told", "a.example"}, {time.Minute, f.Src, "told", "b.example"}}, "b.example", guess},
		{"told twice of the same", []seen{{time.Second, f.Src, "told", "a.example"}, {time.Millisecond, "", "told", "a.example"}}, "a.example", told},
		{"it has asked itself", []seen{{time.Second, f.Src, "40000", "a.example"}, {time.Millisecond, f.Src, "told", "b.example"}}, "a.example", asked},
		{"... two hours ago", []seen{{2 * time.Hour, f.Src, "40000", "a.example"}, {time.Millisecond, f.Src, "told", "b.example"}}, "a.example", asked},
		{"another one of the client's has", []seen{{time.Minute, f.Src, "40001", "a.example"}}, "a.example", told},
		{"somebody else's from the same port", []seen{{time.Minute, "192.168.1.99", "40000", "a.example"}}, "a.example", guess},
	} {
		h, now := newHostNames(), time.Now()
		for _, s := range c.seen {
			if s.as == "told" {
				h.told(dnswatch.Answer{Client: s.by, Name: s.it, Addrs: []string{"198.51.100.200", f.Dst}}, now.Add(-s.ago))
				continue
			}
			g := f
			g.Src = s.by
			fmt.Sscan(s.as, &g.SPort)
			h.saw(g, s.it, now.Add(-s.ago))
		}
		if name, from := h.of(f); name != c.want || from != c.from {
			t.Errorf("%s: %q, %v, want %q, %v", c.name, name, from, c.want, c.from)
		}
	}
}

func TestHostNames_ManyAtOneAddress(t *testing.T) {
	h, now := newHostNames(), time.Now()
	for i := range hostNamesPerAddress {
		h.saw(flowTo(testServer, uint(1+i)), fmt.Sprintf("site%d.example", i+1), now)
	}
	if name, from := h.of(flowTo(testServer, 1)); name != "site1.example" || from != classifier.NameAsked {
		t.Errorf("%q, %v", name, from)
	}
	h.saw(flowTo(testServer, 50), "new.example", now)
	if name, from := h.of(flowTo(testServer, 1)); name != "new.example" || from != classifier.NameGuess {
		t.Errorf("%q, %v, want the first one pushed out by the latest", name, from)
	}
	for range 100 {
		h.saw(flowTo(testServer, 50), "new.example", now)
		h.told(answer("new.example", ip4(testServer)), now)
	}
	if a := h.seen[ip4(testServer)]; len(a.asked) != hostNamesPerAddress || len(a.told) != hostNamesPerAddress {
		t.Errorf("%d and %d entries, want the same one to take up one place", len(a.asked), len(a.told))
	}
}

func TestHostNames_StaySmall(t *testing.T) {
	h, now := newHostNames(), time.Now()
	addr := func(i int) string { return fmt.Sprintf("93.184.%d.%d", i>>8, i&255) }
	for i := range hostNamesAddresses {
		h.told(answer("site.example", addr(i)), now.Add(time.Duration(i)*time.Millisecond))
	}
	h.told(answer("again.example", addr(0)), now.Add(time.Minute))
	h.told(answer("new.example", addr(5000)), now.Add(time.Minute))
	if len(h.seen) != hostNamesAddresses {
		t.Errorf("%d addresses, want no more than %d", len(h.seen), hostNamesAddresses)
	}
	for i, want := range map[int]bool{0: true, 1: false, 2: true, 5000: true} {
		if _, got := h.seen[addr(i)]; got != want {
			t.Errorf("address %d is known: %v, want %v -- the one not seen for longest has to go", i, got, want)
		}
	}
	h.told(answer("later.example", addr(6000)), now.Add(2*hostNamesKeep))
	if len(h.seen) != 1 {
		t.Errorf("%d addresses, want the old ones gone", len(h.seen))
	}
}

func TestHostNames_TellOfTheKnownOnes(t *testing.T) {
	h, f := newHostNames(), flowTo(testServer, 40000)
	h.told(answer("a.example", "198.51.100.1"), time.Now())
	h.known.Store(&map[string]bool{"a.example": true})
	h.told(answer("b.example", "198.51.100.2"), time.Now())
	h.told(answer("a.example", "198.51.100.3", "198.51.100.4"), time.Now())
	h.saw(f, "a.example", time.Now())
	h.saw(f, "b.example", time.Now())
	for _, want := range []classifier.Heard{
		{Name: "a.example", Addrs: []string{"198.51.100.3", "198.51.100.4"}, Flow: classifier.Flow{Src: f.Src}},
		{Name: "a.example", Addrs: []string{f.Dst}, Flow: f},
	} {
		select {
		case got := <-h.heard:
			if !reflect.DeepEqual(got, want) {
				t.Errorf("heard %+v, want %+v", got, want)
			}
		default:
			t.Fatalf("heard nothing, want %+v", want)
		}
	}
	for range 1000 { // and nobody listens
		h.saw(f, "a.example", time.Now())
	}
	if len(h.heard) != cap(h.heard) {
		t.Errorf("%d waiting", len(h.heard))
	}
}

// The names come from the L7 capture, whatever it does with them otherwise.
func TestHandler_PassesNamesOn(t *testing.T) {
	r := newRig(t)
	r.h.names = newHostNames()
	r.h.now = time.Now
	r.h.names.known.Store(&map[string]bool{"tls.example": true, "example.com": true})
	r.feed(clientHelloPacket("tls.example", 443), tcpSnap())
	r.feed(rawTCPv4(testClient, testServer, 54322, 80, 1, nil, []byte("GET / HTTP/1.1\r\nHost: http.example\r\n\r\n")), tcpSnap())
	r.feed(quicPacket(l7snitest.RFC9001ClientInitial()), quicSnap(config.L7SNIQUICAct))
	for sport, want := range map[uint]string{54321: "tls.example", 54322: "http.example", 52000: "example.com"} {
		if name, from := r.h.names.of(flowTo(testServer, sport)); name != want || from != classifier.NameAsked {
			t.Errorf("port %d: %q, %v, want %q", sport, name, from, want)
		}
	}
	for _, want := range []classifier.Flow{flowOf("tcp", testClient, testServer, 54321, 443), flowOf("udp", testClient, testServer, 52000, 443)} {
		select {
		case got := <-r.h.names.heard:
			if got.Flow != want {
				t.Errorf("heard of %+v, want %+v", got.Flow, want)
			}
		default:
			t.Errorf("not heard of %+v", want)
		}
	}
}

// Except for QUIC that is only being watched: "nothing gets redirected" holds for
// a site that is remembered as blocked, too. Its name was passed on, and the
// address went into the redirect set (2027-01-01). What the connection is for
// stays known, a check of the direct path needs that.
func TestHandler_QUICObserveKeepsNamesToItself(t *testing.T) {
	for name, snap := range map[string]l7sniSnapshot{
		"observe":                     quicSnap(config.L7SNIQUICObserve),
		"observe, on a routes list":   quicSnap(config.L7SNIQUICObserve, "example.com"),
		"act without adaptive routes": {quic: config.L7SNIQUICAct},
	} {
		r := newRig(t)
		r.h.names = newHostNames()
		r.h.now = time.Now
		r.h.names.known.Store(&map[string]bool{"example.com": true})
		r.feed(quicPacket(l7snitest.RFC9001ClientInitial()), snap)
		if r.count(statQUICName) != 1 {
			t.Fatalf("%s: setup: %d names seen, want 1", name, r.count(statQUICName))
		}
		select {
		case got := <-r.h.names.heard:
			t.Errorf("%s: passed on %+v, which redirects the address", name, got)
		default:
		}
		f := flowOf("udp", testClient, testServer, 52000, 443)
		if got, from := r.h.names.of(f); got != "example.com" || from != classifier.NameAsked {
			t.Errorf("%s: the connection is for %q, %v, want example.com as asked", name, got, from)
		}
	}
}

// --- listening to DNS ---

// fakeDNS is a dnsAnswers that ends when it is closed, or with err.
type fakeDNS struct {
	answers chan dnswatch.Answer
	closed  chan struct{}
	once    sync.Once
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{answers: make(chan dnswatch.Answer), closed: make(chan struct{})}
}

func (f *fakeDNS) Read() (dnswatch.Answer, error) {
	select {
	case a := <-f.answers:
		return a, nil
	case <-f.closed:
		return dnswatch.Answer{}, os.ErrClosed
	}
}

func (f *fakeDNS) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

type safeLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *safeLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *safeLog) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still waiting: %s", what)
		}
	}
}

func TestDNSListener(t *testing.T) {
	old := dnsRetryAfter
	dnsRetryAfter = time.Millisecond
	t.Cleanup(func() { dnsRetryAfter = old })
	opened := make(chan string, 1000)
	sources := make(chan *fakeDNS, 10)
	l := &dnsListener{names: newHostNames(), open: func(iface string) (dnsAnswers, error) {
		opened <- iface
		select {
		case s := <-sources:
			return s, nil
		default:
			return nil, errors.New("no such device")
		}
	}}
	var log safeLog
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l.on(ctx, "", log.logf)
	l.on(ctx, "br0", log.logf)
	for range 5 { // tries again and again
		if iface := <-opened; iface != "br0" {
			t.Fatalf("listens on %q", iface)
		}
	}
	first, second, third := newFakeDNS(), newFakeDNS(), newFakeDNS()
	sources <- first
	first.answers <- answer("a.example", "198.51.100.1")
	eventually(t, "the answer", func() bool {
		name, _ := l.names.of(classifier.Flow{Src: ip4(testClient), Dst: "198.51.100.1"})
		return name == "a.example"
	})
	l.on(ctx, "br0", log.logf) // as on every tick
	sources <- second
	first.Close() // the bridge is gone for a moment
	second.answers <- answer("a.example", "198.51.100.1")

	sources <- third
	l.on(ctx, "br1", log.logf)
	<-second.closed
	third.answers <- answer("a.example", "198.51.100.1")
	l.on(ctx, "", log.logf)
	<-third.closed

	want := []string{
		"adaptive-route: cannot listen to the DNS answers on br0, trying again every 1ms: no such device",
		"adaptive-route: listening to the DNS answers on br0",
		"adaptive-route: cannot listen to the DNS answers on br0, trying again every 1ms: file already closed",
		"adaptive-route: listening to the DNS answers on br0",
		"adaptive-route: listening to the DNS answers on br1",
	}
	if got := log.all(); got != strings.Join(want, "\n") {
		t.Errorf("log:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

// --- the memory ---

// memoryRig is a siteMemory next to a classifier state.
type memoryRig struct {
	t     *testing.T
	m     *siteMemory
	cfg   *config.Config
	cls   classifier.Config
	state *classifier.State
	log   safeLog
	now   time.Time
	slow  chan struct{} // unless nil: reading the router's lists takes until it is closed
}

func newMemoryRig(t *testing.T, routes ...keenetic.LiveRoute) *memoryRig {
	r := &memoryRig{t: t, m: newSiteMemory(newHostNames()), cfg: wgConfig(), cls: classifier.DefaultConfig(), state: classifier.NewState(), now: time.Now()}
	r.m.dns.open = func(string) (dnsAnswers, error) { return newFakeDNS(), nil }
	path := filepath.Join(t.TempDir(), "c.json")
	if err := r.cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEENETIC_XRAY_CONFIG", path)
	oldRead := l7sniReadRoutes
	l7sniReadRoutes = func(context.Context) ([]keenetic.LiveRoute, error) {
		if r.slow != nil {
			<-r.slow
		}
		if routes == nil {
			return nil, errors.New("not now")
		}
		return routes, nil
	}
	l7sniRouterCache.Store(nil)
	t.Cleanup(func() {
		r.m.off()
		eventually(t, "the reading of the lists", func() bool { return !r.m.reading.Load() })
		l7sniReadRoutes = oldRead
		l7sniRouterCache.Store(nil)
		adaptiveroute.SetKnownSites(nil)
	})
	return r
}

// blocked has the classifier find the sites blocked: each answers through the
// tunnel after it did not do so directly.
func (r *memoryRig) blocked(sites ...string) {
	r.t.Helper()
	data := `{"Version":2,"Names":{`
	for i, s := range sites {
		data += strings.Repeat(",", min(i, 1)) + fmt.Sprintf(`%q:{"Proven":%q}`, s, r.now.Add(-time.Duration(i)*time.Minute).Format(time.RFC3339Nano))
	}
	path := filepath.Join(r.t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(data+"}}"), 0o644); err != nil {
		r.t.Fatal(err)
	}
	state, err := classifier.LoadState(path)
	if err != nil {
		r.t.Fatal(err)
	}
	r.state = state
}

func (r *memoryRig) tick() {
	r.now = r.now.Add(classifyInterval)
	r.m.settings(r.cfg, &r.cls)
	r.m.tick(context.Background(), &r.cls, r.state, "br0", r.now, r.log.logf)
}

// waitsFor returns the sites that would be noticed.
func (r *memoryRig) waitsFor() string {
	known := r.m.names.known.Load()
	var names []string
	for _, n := range []string{"a.example", "www.b.example", "c.example"} {
		if known != nil && (*known)[n] {
			names = append(names, n)
		}
	}
	return strings.Join(names, " ")
}

func (r *memoryRig) listed() string {
	var names []string
	for _, s := range adaptiveroute.KnownSites() {
		names = append(names, s.Name)
	}
	return strings.Join(names, " ")
}

func TestSiteMemory(t *testing.T) {
	r := newMemoryRig(t, keenetic.LiveRoute{Group: "domain-list1", Iface: "UsbLte0", Entries: []string{"b.example"}})
	r.blocked("a.example", "www.b.example", "c.example")
	r.slow = make(chan struct{})
	r.tick()
	if r.waitsFor() != "" || r.listed() != "a.example www.b.example c.example" {
		t.Errorf("waits for %q, lists %q before the router's own lists have been read", r.waitsFor(), r.listed())
	}
	close(r.slow)
	eventually(t, "the router's lists", func() bool { return l7sniRouterCache.Load() != nil })
	r.tick()
	if r.waitsFor() != "a.example c.example" || r.listed() != "a.example c.example" {
		t.Errorf("waits for %q, lists %q, want all but the one that goes to the modem", r.waitsFor(), r.listed())
	}

	// A list of our own that does the same.
	r.cfg = wgConfig()
	r.cfg.Routing.Lists = []config.RouteList{{Name: "x", Interface: "UsbLte0", Entries: []string{"c.example"}}}
	r.now = r.now.Add(sitesPublishEvery)
	r.tick()
	if r.waitsFor() != "a.example" {
		t.Errorf("waits for %q", r.waitsFor())
	}

	// Excluded.
	r.cls.UserExcludedName = func(name string) bool { return name == "a.example" }
	classifier.ClrPurgeExcluded(&r.cls, r.state, r.now)
	r.tick()
	if r.waitsFor() != "" || r.listed() != "" {
		t.Errorf("waits for %q, lists %q right after it was excluded", r.waitsFor(), r.listed())
	}
	r.cls.UserExcludedName = nil

	// Switched off, and on again: that forgets everything.
	r.cfg = wgConfig()
	r.blocked("a.example")
	r.now = r.now.Add(sitesPublishEvery)
	r.tick()
	if r.waitsFor() != "a.example" {
		t.Fatalf("setup: waits for %q", r.waitsFor())
	}
	r.cfg.AdaptiveRoute.DisableNames = true
	r.tick()
	if r.waitsFor() != "" || r.listed() != "" || r.m.dns.iface != "" {
		t.Errorf("switched off: waits for %q, lists %q, listens on %q", r.waitsFor(), r.listed(), r.m.dns.iface)
	}
	r.cfg.AdaptiveRoute.DisableNames = false
	r.tick()
	if r.waitsFor() != "" || r.m.dns.iface != "br0" {
		t.Errorf("switched on again: waits for %q, listens on %q", r.waitsFor(), r.m.dns.iface)
	}

	// All of adaptive routing off.
	r.blocked("a.example")
	r.now = r.now.Add(sitesPublishEvery)
	r.tick()
	r.m.off()
	if r.waitsFor() != "" || r.m.dns.iface != "" {
		t.Errorf("adaptive routing off: waits for %q, listens on %q", r.waitsFor(), r.m.dns.iface)
	}
	r.tick()
	if r.waitsFor() != "a.example" || r.m.dns.iface != "br0" {
		t.Errorf("adaptive routing on again: waits for %q, listens on %q", r.waitsFor(), r.m.dns.iface)
	}
}

// The L7 capture reads the router's lists all the time. When it is off, nobody
// does, and one of the router's settings pages can keep them from being read.
func TestSiteMemory_ReadsTheRoutersLists(t *testing.T) {
	r := newMemoryRig(t)
	for range 10 {
		r.tick()
	}
	eventually(t, "the attempt", func() bool { return !r.m.reading.Load() && r.log.all() != "" })
	if got := r.log.all(); strings.Count(got, "not now") != 1 {
		t.Errorf("want one attempt for now, log:\n%s", got)
	}
	r.now = r.now.Add(sitesRetryAfter)
	r.tick()
	eventually(t, "the second attempt", func() bool { return strings.Count(r.log.all(), "not now") == 2 })

	eventually(t, "the end of it", func() bool { return !r.m.reading.Load() })
	l7sniRouterCache.Store(&l7sniRouterNames{at: r.now})
	r.now = r.now.Add(l7sniRouterMaxAge / 2)
	r.tick()
	if r.m.reading.Load() || r.m.readAt.Equal(r.now) {
		t.Error("read again, with a fresh copy there")
	}
	r.now = r.now.Add(l7sniRouterMaxAge / 2)
	r.tick()
	if !r.m.readAt.Equal(r.now) {
		t.Error("not read again, with an old copy")
	}
}

// --- what the operator gets to see ---

func TestNoteAdaptiveAction_KnownSites(t *testing.T) {
	now := time.Now()
	base := hourCounts(now)
	const ip = "198.51.100.71"
	t.Cleanup(func() { adaptiveroute.ForgetNote(ip) })
	named := classifier.Action{Kind: classifier.ActionAddIP, IP: ip, TTL: 30 * time.Minute, Tier: classifier.TierNamed, Reason: classifier.ReasonKnownName, Name: "site.example", Flow: classifier.Flow{Src: "192.168.1.50"}}
	if line := noteAdaptiveAction(named, now); line != "" {
		t.Errorf("%q, though nobody has connected to it", line)
	}
	if n, ok := adaptiveroute.LookupNote(ip); !ok || n.Tier != adaptiveroute.TierNamed || n.Host != "site.example" || n.Client != "192.168.1.50" {
		t.Errorf("note: %+v, %v", n, ok)
	}
	if d := hourCounts(now).Of(adaptiveroute.EventProbation) - base.Of(adaptiveroute.EventProbation); d != 0 {
		t.Errorf("counted as %d probations", d)
	}

	used := probationAction(ip, classifier.ReasonKnownName)
	used.TTL, used.Name = 30*time.Minute, "site.example"
	if line := noteAdaptiveAction(used, now); line != "adaptive-route: redirecting 198.51.100.71 [probation 30m: known-name site.example, client 192.168.1.50 tcp/443]" {
		t.Errorf("line = %q", line)
	}
	got := hourCounts(now)
	for _, ev := range []adaptiveroute.Event{adaptiveroute.EventProbation, adaptiveroute.EventNamed} {
		if d := got.Of(ev) - base.Of(ev); d != 1 {
			t.Errorf("event %d moved by %d", ev, d)
		}
	}

	if line := noteAdaptiveAction(classifier.Action{Kind: classifier.ActionRemember, Name: "site.example"}, now); !strings.HasPrefix(line, "adaptive-route: site.example is blocked: remembered") {
		t.Errorf("line = %q", line)
	}
	if line := noteAdaptiveAction(classifier.Action{Kind: classifier.ActionForget, Name: "site.example", Reason: classifier.ReasonWorksDirectly}, now); line != "adaptive-route: site.example is forgotten [works-directly]" {
		t.Errorf("line = %q", line)
	}
}

func TestTransportAdaptiveNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", path)
	t.Setenv("KEENETIC_XRAY_PID_FILE", filepath.Join(t.TempDir(), "none"))
	cfg := config.Default()
	for _, arg := range []string{"off", "on"} {
		if err := transportAdaptive(cfg, []string{"names", arg}); err != nil {
			t.Fatal(err)
		}
		if saved, err := config.Load(path); err != nil || saved.AdaptiveRoute.DisableNames != (arg == "off") {
			t.Errorf("names %s: %+v, %v", arg, saved.AdaptiveRoute, err)
		}
	}
	for _, args := range [][]string{{"names", "maybe"}, {"names", "on", "off"}} {
		if err := transportAdaptive(cfg, args); err == nil {
			t.Errorf("%v should have errored", args)
		}
	}

	now := time.Now()
	snap := &adaptiveroute.Snapshot{At: now, Sites: []adaptiveroute.KnownSite{{Name: "a.example", Proven: now.Add(-5 * time.Minute)}}}
	shown := func(change func(c *config.Config), snap *adaptiveroute.Snapshot) string {
		c := config.Default()
		c.AdaptiveRoute.Enabled = true
		if change != nil {
			change(c)
		}
		var b bytes.Buffer
		printKnownSites(&b, c, snap, now)
		return b.String()
	}
	if got := shown(nil, snap); !strings.Contains(got, "память на сайты: вкл") || !strings.Contains(got, "Сайтов в памяти: 1 ") || !strings.Contains(got, "  a.example — заблокирован, проверено 5м назад\n") {
		t.Errorf("the list:\n%s", got)
	}
	for what, got := range map[string]string{
		"names off":    shown(func(c *config.Config) { c.AdaptiveRoute.DisableNames = true }, snap),
		"adaptive off": shown(func(c *config.Config) { c.AdaptiveRoute.Enabled = false }, snap),
		"no snapshot":  shown(nil, nil),
	} {
		if strings.Contains(got, "a.example") || strings.Contains(got, "Сайтов в памяти") {
			t.Errorf("%s:\n%s", what, got)
		}
	}
}

// The bot shows a name for an address that is no more than a guess, and the
// operator excludes that site.
func TestApplyExclusionChange_GuessedName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script in place of ipset")
	}
	const addr, other = "198.51.100.91", "198.51.100.92"
	dir := t.TempDir()
	set := filepath.Join(dir, "set")
	script := `#!/bin/sh
case "$1" in
list) sed "s/^/add $2 /" "` + set + `" ;;
del) grep -v "^$3 " "` + set + `" > "` + set + `.new"; mv "` + set + `.new" "` + set + `" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ipset"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(set, []byte(addr+" timeout 900\n"+other+" timeout 900\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	state := classifier.NewState()
	for _, a := range []string{addr, other} {
		state.OK[0][a] = now.Add(time.Hour)
	}
	adaptiveroute.NoteAdded(adaptiveroute.Note{Addr: addr, Tier: adaptiveroute.TierConfirmed, Host: "www.site.example", At: now})
	t.Cleanup(func() { adaptiveroute.ForgetNote(addr) })

	path := filepath.Join(dir, "exclude.txt")
	if _, _, err := adaptiveroute.AddExclusion(path, "site.example"); err != nil {
		t.Fatal(err)
	}
	ex, err := adaptiveroute.LoadExclusions(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := classifier.DefaultConfig()
	cfg.UserExcluded, cfg.UserExcludedOverlap, cfg.UserExcludedName = ex.Contains, ex.Overlaps, ex.HasSite
	applyExclusionChange(context.Background(), &cfg, state, ex, now, t.Logf)
	if left, _ := os.ReadFile(set); string(left) != other+" timeout 900\n" {
		t.Errorf("the set holds %q", left)
	}
	if _, still := state.OK[0][addr]; still || len(state.OK[0]) != 1 {
		t.Errorf("the classifier goes on taking %v for redirected", state.OK[0])
	}
}
