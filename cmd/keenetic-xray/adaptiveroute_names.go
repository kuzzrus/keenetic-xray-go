package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/dnswatch"
)

// Which site is behind an address is something that only the clients know, but
// two things give it away: the DNS answers on their way to them (internal/dnswatch)
// and the first packet of a connection (the L7 capture, if it is on). Both come
// together in this file, and adaptive routing makes two things of it:
//
//   - the name of the site that a connection goes to. The router tries the direct
//     path under it, and remembers it if the site turns out to be blocked;
//   - word of a site that is remembered as blocked while there is time to do
//     something about it: when a client has just been told where the site is, or
//     is about to talk to it. See internal/classifier's names.go for the rest.

// --- the names ---

// clientNames is what has been seen lately.
var clientNames = newHostNames()

const (
	hostNamesKeep       = time.Hour
	hostNamesPerAddress = 8 // browsers open six connections at once
	hostNamesAddresses  = 1024
	// hostNamesFresh: whoever asks where a site is wants to go there, and most of
	// them do within milliseconds.
	hostNamesFresh = 2 * time.Second
)

// hostNames remembers which sites the LAN clients have found at which address.
type hostNames struct {
	mu   sync.Mutex
	seen map[string]addressNames // by address

	known atomic.Pointer[map[string]bool] // the sites that heard is about
	heard chan classifier.Heard
}

// addressNames are the names that one address has gone by, the latest first.
type addressNames struct {
	asked []hostNameSeen // by connections to it
	told  []hostNameSeen // to clients, or known to them for having asked before
}

type hostNameSeen struct {
	name, client string
	sport        uint // of the connection
	at           time.Time
}

func newHostNames() *hostNames {
	return &hostNames{seen: map[string]addressNames{}, heard: make(chan classifier.Heard, 64)}
}

// saw notes that f has asked for name, and passes it on: if the site is remembered
// as blocked, the address goes into the redirect set.
func (h *hostNames) saw(f classifier.Flow, name string, now time.Time) {
	h.tell(classifier.Heard{Name: name, Addrs: []string{f.Dst}, Flow: f})
	h.noted(f, name, now)
}

// noted is saw for a capture that only watches. The name is there for whoever
// asks what the connection is for, such as a check of the direct path, and
// nothing else comes of it.
func (h *hostNames) noted(f classifier.Flow, name string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.address(f.Dst, now)
	a.asked = inFront(a.asked, hostNameSeen{name: name, client: f.Src, sport: f.SPort, at: now})
	a.told = inFront(a.told, hostNameSeen{name: name, client: f.Src, at: now})
	h.seen[f.Dst] = a
}

// told notes what a client was told.
func (h *hostNames) told(d dnswatch.Answer, now time.Time) {
	h.tell(classifier.Heard{Name: d.Name, Addrs: d.Addrs, Flow: classifier.Flow{Src: d.Client}})
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, addr := range d.Addrs {
		a := h.address(addr, now)
		a.told = inFront(a.told, hostNameSeen{name: d.Name, client: d.Client, at: now})
		h.seen[addr] = a
	}
}

// tell passes x on if anybody wants to know. It has to be quick: the client may
// be a millisecond away from connecting.
func (h *hostNames) tell(x classifier.Heard) {
	if known := h.known.Load(); known == nil || !(*known)[x.Name] {
		return
	}
	select {
	case h.heard <- x:
	default: // the loop is held up, and has more to do than this already
	}
}

// inFront puts s in front of list, in place of an older entry that differs from it
// in nothing but the time.
func inFront(list []hostNameSeen, s hostNameSeen) []hostNameSeen {
	next := append(make([]hostNameSeen, 0, min(len(list)+1, hostNamesPerAddress)), s)
	for _, old := range list {
		if len(next) == hostNamesPerAddress {
			break
		}
		if old.name != s.name || old.client != s.client || old.sport != s.sport {
			next = append(next, old)
		}
	}
	return next
}

// address returns what there is on addr, and makes room for it if that is nothing.
func (h *hostNames) address(addr string, now time.Time) addressNames {
	a, known := h.seen[addr]
	if known || len(h.seen) < hostNamesAddresses {
		return a
	}
	oldest, at := "", now
	for other, names := range h.seen {
		switch latest := names.told[0].at; {
		case now.Sub(latest) > hostNamesKeep:
			delete(h.seen, other)
		case !latest.After(at):
			oldest, at = other, latest
		}
	}
	if len(h.seen) >= hostNamesAddresses {
		delete(h.seen, oldest)
	}
	return a
}

// of returns the name of the site that f goes to, and how sure that is.
func (h *hostNames) of(f classifier.Flow) (string, classifier.NameSource) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, now := h.seen[f.Dst], time.Now()
	for _, s := range a.asked {
		if s.client == f.Src && s.sport == f.SPort {
			return s.name, classifier.NameAsked
		}
	}
	// One address can be home to any number of sites. If the client knows of
	// several, it is the one that it has just heard of.
	for _, age := range []time.Duration{hostNamesFresh, hostNamesKeep} {
		name, several := "", false
		for _, s := range a.told {
			if (s.client == f.Src || s.client == "") && now.Sub(s.at) <= age {
				several = several || (name != "" && name != s.name)
				name = s.name
			}
		}
		if several {
			break
		}
		if name != "" {
			return name, classifier.NameTold
		}
	}
	if len(a.told) == 0 || now.Sub(a.told[0].at) > hostNamesKeep {
		return "", classifier.NameUnknown
	}
	return a.told[0].name, classifier.NameGuess
}

// flowOf describes a captured packet the way conntrack does its connection.
func flowOf(proto string, src, dst [4]byte, sport, dport uint16) classifier.Flow {
	f := classifier.Flow{L4Proto: 6, Proto: proto, Src: net.IP(src[:]).String(), Dst: net.IP(dst[:]).String(), SPort: uint(sport), DPort: uint(dport)}
	if proto == "udp" {
		f.L4Proto = 17
	}
	return f
}

// --- the DNS answers ---

// dnsRetryAfter is how long to wait after the listening broke off: the bridge is
// gone for a moment while the router applies a change of its settings.
var dnsRetryAfter = 5 * time.Second

// dnsListener listens for as long as somebody wants it to.
type dnsListener struct {
	names *hostNames
	open  func(iface string) (dnsAnswers, error)
	iface string // "": not listening
	stop  context.CancelFunc
}

type dnsAnswers interface {
	Read() (dnswatch.Answer, error)
	Close() error
}

// on makes it listen on iface, or nowhere if that is "".
func (l *dnsListener) on(ctx context.Context, iface string, logf func(string, ...any)) {
	if iface == l.iface {
		return
	}
	if l.stop != nil {
		l.stop()
	}
	l.iface, l.stop = iface, nil
	if iface != "" {
		ctx, l.stop = context.WithCancel(ctx)
		go l.listen(ctx, iface, logf)
	}
}

func (l *dnsListener) listen(ctx context.Context, iface string, logf func(string, ...any)) {
	said := ""
	say := func(line string) {
		if line != said {
			logf("adaptive-route: %s", line)
			said = line
		}
	}
	for {
		err := func() error {
			w, err := l.open(iface)
			if err != nil {
				return err
			}
			defer w.Close()
			defer context.AfterFunc(ctx, func() { w.Close() })() // that ends the Read
			say("listening to the DNS answers on " + iface)
			for {
				a, err := w.Read()
				if err != nil {
					return err
				}
				l.names.told(a, time.Now())
			}
		}()
		if ctx.Err() != nil {
			return
		}
		say(fmt.Sprintf("cannot listen to the DNS answers on %s, trying again every %s: %v", iface, dnsRetryAfter, err))
		select {
		case <-ctx.Done():
			return
		case <-time.After(dnsRetryAfter):
		}
	}
}

// --- the memory ---

const (
	// sitesPublishEvery is how often the list of the remembered sites is gone
	// through when nothing has been added to it: they expire.
	sitesPublishEvery = time.Minute
	// sitesRetryAfter is the least time between two attempts to read the router's
	// own lists.
	sitesRetryAfter = time.Minute
)

// siteMemory is what the classifier's memory for sites needs of the world.
type siteMemory struct {
	names *hostNames
	dns   dnsListener

	on        bool
	rev       int // of the list that was published last
	published time.Time

	// The operator's lists that lead elsewhere than into our own xray.
	cfg     *config.Config // that elsewhere was made from
	ours    l7sniDomainSet
	reading atomic.Bool
	readAt  time.Time // when that was tried last
}

func newSiteMemory(names *hostNames) *siteMemory {
	m := &siteMemory{names: names, dns: dnsListener{names: names}}
	m.dns.open = func(iface string) (dnsAnswers, error) { return dnswatch.Open(iface) }
	return m
}

// settings applies the operator's choice to clsCfg.
func (m *siteMemory) settings(cfg *config.Config, clsCfg *classifier.Config) {
	clsCfg.NameOf = m.names.of
	clsCfg.RememberNames = !cfg.AdaptiveRoute.DisableNames
	if cfg != m.cfg {
		m.cfg, m.ours = cfg, l7sniVetoFrom(cfg)
	}
	clsCfg.RoutedElsewhere = m.routedElsewhere
}

// routedElsewhere reports whether the operator sends name somewhere else than
// into our own xray: down another VPN, or out directly. Such a site is not ours to
// take, just as for the L7 capture (l7sniVetoFrom).
func (m *siteMemory) routedElsewhere(name string) bool {
	r := l7sniRouterCache.Load()
	return m.ours.matches(name) || (r != nil && r.veto.matches(name))
}

// tick keeps things going while adaptive routing is on. iface is where the
// clients are. Call it after settings.
func (m *siteMemory) tick(ctx context.Context, clsCfg *classifier.Config, state *classifier.State, iface string, now time.Time, logf func(string, ...any)) {
	on := clsCfg.RememberNames
	if !on {
		iface = ""
	}
	m.dns.on(ctx, iface, logf)
	if on {
		m.readLists(ctx, now, logf)
	}
	if on == m.on && state.NamesRev() == m.rev && now.Sub(m.published) < sitesPublishEvery {
		return
	}
	sites := state.KnownNames(clsCfg, now)
	m.on, m.rev, m.published = on, state.NamesRev(), now
	list, known := make([]adaptiveroute.KnownSite, 0, len(sites)), make(map[string]bool, len(sites))
	for _, s := range sites {
		list = append(list, adaptiveroute.KnownSite{Name: s.Name, Proven: s.Proven})
		known[s.Name] = true
	}
	adaptiveroute.SetKnownSites(list)
	if l7sniRouterCache.Load() == nil {
		// Whether the router's own lists have something to say about them is not
		// known yet.
		known, m.published = nil, time.Time{}
	}
	m.names.known.Store(&known)
}

// off stops everything until the next tick.
func (m *siteMemory) off() {
	m.dns.on(context.Background(), "", nil)
	m.names.known.Store(nil)
	m.published = time.Time{}
}

// readLists has the router's own lists read if nobody else does. The L7 capture
// does it all the time, while it is on.
func (m *siteMemory) readLists(ctx context.Context, now time.Time, logf func(string, ...any)) {
	if r := l7sniRouterCache.Load(); r != nil && now.Sub(r.at) < l7sniRouterMaxAge {
		return
	}
	if now.Sub(m.readAt) < sitesRetryAfter || !m.reading.CompareAndSwap(false, true) {
		return
	}
	m.readAt = now
	go func() {
		defer m.reading.Store(false)
		if err := l7sniRefreshRouterNames(ctx, logf); err != nil && ctx.Err() == nil {
			logf("adaptive-route: reading the router's own lists: %v", err)
		}
	}()
}

// --- CLI: transport adaptive names ---

// adaptiveRouteNames is `transport adaptive names [on|off]`: without an argument
// it lists the sites that the daemon remembers.
func adaptiveRouteNames(cfg *config.Config, args []string) error {
	switch {
	case len(args) == 0:
		snap, _ := adaptiveroute.ReadSnapshot(adaptiveRouteSnapshotPath())
		printKnownSites(os.Stdout, cfg, snap, time.Now())
		return nil
	case len(args) > 1 || (args[0] != "on" && args[0] != "off"):
		return fmt.Errorf("usage: keenetic-xray transport adaptive names [on|off]")
	}
	cfg.AdaptiveRoute.DisableNames = args[0] == "off"
	if err := cfg.Save(configPath()); err != nil {
		return err
	}
	fmt.Println(cfg.AdaptiveRoute.NamesRU())
	applyDaemonChange(bufio.NewReader(os.Stdin), true) // see adaptiveRouteCheck
	return nil
}

func printKnownSites(w io.Writer, cfg *config.Config, snap *adaptiveroute.Snapshot, now time.Time) {
	fmt.Fprintln(w, cfg.AdaptiveRoute.NamesRU())
	switch {
	case cfg.AdaptiveRoute.DisableNames:
		return
	case !cfg.AdaptiveRoute.Enabled:
		fmt.Fprintln(w, "адаптивная маршрутизация выключена (transport adaptive on)")
		return
	case snap == nil:
		fmt.Fprintln(w, "Снимка демона нет — список недоступен (демон не запущен или ещё ничего не ловил).")
		return
	}
	fmt.Fprintf(w, "Сайтов в памяти: %d (снимок демона от %s)\n", len(snap.Sites), snap.At.Local().Format("15:04:05"))
	for _, s := range snap.Sites {
		fmt.Fprintf(w, "  %s — заблокирован, проверено %s назад\n", s.Name, adaptiveroute.FormatLeft(now.Sub(s.Proven)))
	}
	if len(snap.Sites) > 0 {
		fmt.Fprintln(w, "Не пускать сайт в туннель: keenetic-xray transport adaptive exclude <сайт>")
	}
}
