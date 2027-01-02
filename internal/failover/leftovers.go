package failover

import (
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// StopLeftovers ends what a daemon that died without cleaning up left running,
// see xrayctl.StopLeftovers. Run does it before it starts its own; the init
// script asks for it (`internal stop-leftovers`) where no daemon follows.
func StopLeftovers(paths Paths, cfg *config.Config, logf func(format string, a ...any)) {
	xrayctl.StopLeftovers(leftovers(paths, cfg), logf)
}

// leftovers is every process that a daemon keeps running, or starts for a while.
func leftovers(paths Paths, cfg *config.Config) []xrayctl.Leftover {
	return []xrayctl.Leftover{
		{Name: "the production xray", Binary: paths.XrayBinary, Args: xrayctl.RunArgs(paths.ProductionConfig)},
		{Name: "the pretest xray", Binary: paths.XrayBinary, Args: xrayctl.RunArgs(paths.PretestConfig)},
		{Name: "the quality sweep's xray", Binary: paths.XrayBinary, Args: xrayctl.RunArgs(paths.SweepConfig)},
		{Name: "the production naive", Binary: paths.NaiveBinary, Args: []string{naiveSettingsPath(paths, naiveProdName)}},
		{Name: "the pretest naive", Binary: paths.NaiveBinary, Args: []string{naiveSettingsPath(paths, naivePretestName)}},
		// Those of a daemon from before the settings went into a file: an
		// update leaves them running, with the password in their arguments.
		{Name: "the production naive", Binary: paths.NaiveBinary, Args: []string{naiveListenArg(naiveProdPort(cfg))}},
		{Name: "the pretest naive", Binary: paths.NaiveBinary, Args: []string{naiveListenArg(naivePretestPort(cfg))}},
	}
}
