package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
	"github.com/kuzzrus/keenetic-xray-go/internal/meminfo"
)

// daemonPaths is where the daemon's processes and their configs are.
func daemonPaths() failover.Paths {
	return failover.Paths{
		XrayBinary:       xrayBinaryPath(),
		NaiveBinary:      naiveBinaryPath(),
		ProductionConfig: productionConfigPath(),
		PretestConfig:    pretestConfigPath(),
		SweepConfig:      qualitySweepConfigPath(),
		Env:              coreEnv(),
	}
}

// coreEnv is what xray gets on top of the daemon's own environment. On a router
// with 128 MB of RAM that is a limit for its heap, which Go otherwise lets grow to
// twice what is in use; close to the limit it collects more often instead. It is
// not a hard one: what is really in use may go over it.
func coreEnv() []string {
	if !lowRAM() || os.Getenv("GOMEMLIMIT") != "" {
		return nil
	}
	return []string{"GOMEMLIMIT=24MiB"}
}

// lowRAM is a variable for the tests.
var lowRAM = meminfo.Small

// cmdStopLeftovers ends the xray and naive of a daemon that died without taking
// them along. A new daemon does that by itself; this is for the init script's
// `stop` and `kill`, after which there is none. What belongs to a daemon that is
// running stays, so it does no harm at any time.
func cmdStopLeftovers() error {
	cfg, err := config.Load(configPath())
	if err != nil {
		cfg = config.Default() // only the ports of the naive sidecars come from it
	}
	failover.StopLeftovers(daemonPaths(), cfg, func(format string, a ...any) {
		fmt.Printf("keenetic-xray: "+format+"\n", a...)
	})
	return clearStoppedRedirect()
}

// Keep set membership for a restart. No packet should be redirected
// while the production listener is gone. Shutdown has cancelled the
// daemon context already, so give cleanup its own bounded lifetime.
func clearStoppedRedirect() error {
	if !keenetic.Available() || otherDaemonPID() != 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := adaptiveroute.ClearRedirect(ctx); err != nil {
		return fmt.Errorf("clearing adaptive rules on stop: %w", err)
	}
	return nil
}
