package main

import (
	"fmt"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
)

// daemonPaths is where the daemon's processes and their configs are.
func daemonPaths() failover.Paths {
	return failover.Paths{
		XrayBinary:       xrayBinaryPath(),
		NaiveBinary:      naiveBinaryPath(),
		ProductionConfig: productionConfigPath(),
		PretestConfig:    pretestConfigPath(),
		SweepConfig:      qualitySweepConfigPath(),
	}
}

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
	return nil
}
