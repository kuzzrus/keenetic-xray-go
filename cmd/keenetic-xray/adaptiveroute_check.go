package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/directpath"
)

// The router trying the direct path itself: internal/classifier picks the
// addresses and draws the conclusions, internal/directpath does the connecting,
// and this file stands between the two. The host names come from the L7 capture,
// if it is on.

const (
	// maxDirectChecks is how many addresses are tried at a time. One takes a
	// second when all is well and up to ten when nobody answers.
	maxDirectChecks = 3
	// directCheckTimeout is for whatever its own time limits do not cover.
	directCheckTimeout = 30 * time.Second
)

// directChecks runs the checks that the classifier asks for.
type directChecks struct {
	check   func(context.Context, directpath.Target) directpath.Result
	names   *hostNames
	results chan classifier.CheckResult
}

func newDirectChecks(names *hostNames) *directChecks {
	return &directChecks{
		check:   directpath.New().Check,
		names:   names,
		results: make(chan classifier.CheckResult, maxDirectChecks),
	}
}

// settings applies the operator's choice, and the way that a check would take
// right now, to clsCfg.
func (d *directChecks) settings(cfg *config.Config, clsCfg *classifier.Config) {
	clsCfg.NameOf = d.names.of
	clsCfg.MaxChecks, clsCfg.WANAddr = 0, ""
	if !cfg.AdaptiveRoute.DisableDirectCheck {
		clsCfg.MaxChecks, clsCfg.WANAddr = maxDirectChecks, directpath.LocalAddr()
	}
}

// adaptiveRouteCheck is `transport adaptive check {on|off}`. The classify loop
// reads the setting on its next tick, but the bot's handler has a copy of the
// config of its own, and would undo this with the next thing it saves.
func adaptiveRouteCheck(cfg *config.Config, args []string) error {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return fmt.Errorf("usage: keenetic-xray transport adaptive check <on|off>")
	}
	cfg.AdaptiveRoute.DisableDirectCheck = args[0] == "off"
	if err := cfg.Save(configPath()); err != nil {
		return err
	}
	fmt.Println(cfg.AdaptiveRoute.DirectCheckRU())
	applyDaemonChange(bufio.NewReader(os.Stdin), true)
	return nil
}

// start sets out to do what a, an ActionCheckDirect, asks for. The answer comes
// through d.results.
func (d *directChecks) start(ctx context.Context, a classifier.Action) {
	go func() {
		cctx, cancel := context.WithTimeout(ctx, directCheckTimeout)
		defer cancel()
		r := classifier.CheckResult{Asked: a, Got: d.check(cctx, directpath.Target{IP: a.IP, Port: a.Flow.DPort, Name: a.Name})}
		select {
		case d.results <- r:
		case <-ctx.Done():
		}
	}()
}

// noteDirectCheck counts r and returns the log line for it, "" when nothing came
// of a check that nothing but an idle connection had asked for: that is most of
// them.
func noteDirectCheck(r classifier.CheckResult, now time.Time) string {
	adaptiveroute.RecordEvent(adaptiveroute.EventCheck, now)
	if r.Got.Verdict == directpath.Unknown {
		adaptiveroute.RecordEvent(adaptiveroute.EventUnclear, now)
	}
	if v := r.Got.Verdict; r.Asked.Reason == classifier.ReasonFrozen && (v == directpath.Works || v == directpath.Unknown) {
		return ""
	}
	site := ""
	if r.Got.Name != "" {
		site = " (" + r.Got.Name + ")"
	}
	return fmt.Sprintf("adaptive-route: tried %s%s directly, port %d: %s, %s [%.1fs]",
		r.Asked.IP, site, r.Asked.Flow.DPort, r.Got.Verdict, r.Got.Detail, r.Got.Took.Seconds())
}

// clientNames is what the L7 capture has seen lately, for the direct checks.
var clientNames = newHostNames()

const (
	hostNamesKeep       = time.Hour
	hostNamesPerAddress = 8 // browsers open six connections at once
	hostNamesAddresses  = 1024
)

// hostNames remembers which sites the LAN clients have asked which address for.
type hostNames struct {
	mu   sync.Mutex
	seen map[string][]hostNameSeen // by address, the latest first
}

type hostNameSeen struct {
	name, client string
	sport        uint
	at           time.Time
}

func newHostNames() *hostNames { return &hostNames{seen: map[string][]hostNameSeen{}} }

// saw notes that a connection from src:sport to dst has asked for name.
func (h *hostNames) saw(src, dst [4]byte, sport uint16, name string, now time.Time) {
	addr := net.IP(dst[:]).String()
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, known := h.seen[addr]; !known && len(h.seen) >= hostNamesAddresses {
		h.makeRoom(now)
	}
	list := append([]hostNameSeen{{name: name, client: net.IP(src[:]).String(), sport: uint(sport), at: now}}, h.seen[addr]...)
	h.seen[addr] = list[:min(len(list), hostNamesPerAddress)]
}

// makeRoom drops what is too old to be of use, and one more address if that
// was nothing.
func (h *hostNames) makeRoom(now time.Time) {
	oldest, at := "", now
	for addr, list := range h.seen {
		switch latest := list[0].at; {
		case now.Sub(latest) > hostNamesKeep:
			delete(h.seen, addr)
		case !latest.After(at):
			oldest, at = addr, latest
		}
	}
	if len(h.seen) >= hostNamesAddresses {
		delete(h.seen, oldest)
	}
}

// of returns the name that f asked for, or else the latest one that anybody has
// asked f's destination for; sure tells the two apart.
func (h *hostNames) of(f classifier.Flow) (name string, sure bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.seen[f.Dst]
	for _, s := range list {
		if s.client == f.Src && s.sport == f.SPort {
			return s.name, true
		}
	}
	if len(list) == 0 || time.Since(list[0].at) > hostNamesKeep {
		return "", false
	}
	return list[0].name, false
}
