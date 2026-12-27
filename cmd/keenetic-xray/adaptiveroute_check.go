package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/directpath"
)

// The router trying the direct path itself: internal/classifier picks the
// addresses and draws the conclusions, internal/directpath does the connecting,
// and this file stands between the two.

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
	results chan classifier.CheckResult
}

func newDirectChecks() *directChecks {
	return &directChecks{
		check:   directpath.New().Check,
		results: make(chan classifier.CheckResult, maxDirectChecks),
	}
}

// settings applies the operator's choice, and the way that a check would take
// right now, to clsCfg.
func (d *directChecks) settings(cfg *config.Config, clsCfg *classifier.Config) {
	clsCfg.MaxChecks, clsCfg.WANAddr = maxDirectChecks, directpath.LocalAddr()
	if cfg.AdaptiveRoute.DisableDirectCheck {
		clsCfg.MaxChecks = 0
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
