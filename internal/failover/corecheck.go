package failover

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/meminfo"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// coreCheckTimeout bounds one `xray run -test`: unpacking the binary and
// building the instance takes a few seconds on the slowest routers.
const coreCheckTimeout = 45 * time.Second

// smallRAM is a variable for the tests.
var smallRAM = meminfo.Small

// validateCore is a variable so tests can stand in for the cores.
var validateCore = xrayctl.ValidateConfigData

// productionConfig renders the config the production instance runs profile
// with. listen is the host of the inbound that Keenetic's Proxy interface
// connects to ("" = loopback, like the other one always) and sidecarSOCKS the
// naive sidecar's port, 0 when profile needs none.
func productionConfig(cfg *config.Config, profile config.Profile, listen string, tun *config.TunInboundOptions, sidecarSOCKS int) ([]byte, error) {
	// LANPort == 0 otherwise exposes every remaining inbound on ListenHost.
	if cfg.Proxy0Port() == 0 {
		listen = ""
	}
	return config.GenerateXrayConfig(config.XrayConfigOptions{
		SOCKSPort:    cfg.Failover.SOCKSInbound(),
		HTTPPort:     cfg.Failover.HTTPInbound(),
		ListenHost:   listen,
		LANPort:      cfg.Proxy0Port(),
		Outbound:     profile,
		XHTTPMode:    cfg.XHTTPMode,
		WG:           wgInboundOpts(cfg),
		Tun:          tun,
		Transparent:  transparentInboundOpts(cfg),
		SidecarSOCKS: sidecarSOCKS,
		AccessLog:    cfg.XrayAccessLog, // pretest and the quality sweep never log connections
		SmallRAM:     smallRAM(),
	})
}

// CoreCheck is the check behind xraycore.Options.Accepts: does a core about to be
// installed load the configs this build would start it with -- one per active
// slot? The installed core is run only when the new one refuses, to tell "this
// core dropped something we write" from a profile no core would take (a mistyped
// REALITY key, say): the latter is not the new core's fault, and must not pin the
// router to the old one.
type CoreCheck struct {
	ctx       context.Context
	cfg       *config.Config
	installed string
	before    map[string]error // what the installed core said of a config, once Remember has asked it
}

// CoreAccepts is the check for a core that is to replace the one at installed.
func CoreAccepts(ctx context.Context, cfg *config.Config, installed string) *CoreCheck {
	return &CoreCheck{ctx: ctx, cfg: cfg, installed: installed}
}

// Remember asks the installed core now, for xraycore.Options.BeforeRemoval: on a
// flash that cannot hold two cores the new one is tried only after the old one
// went, and a core that is not there refuses everything -- which would read as
// "no core takes this profile" and let any new core in.
func (c *CoreCheck) Remember() error {
	c.before = map[string]error{}
	return eachActiveConfig(c.cfg, func(data []byte) error {
		err := checkCore(c.ctx, c.installed, data)
		c.before[string(data)] = err
		if err != nil && !rejected(err) {
			return fmt.Errorf("%w: installed core: %w", xraycore.ErrCheckInconclusive, err)
		}
		return nil
	})
}

func rejected(err error) bool {
	var refusal *xrayctl.ConfigRejection
	return errors.As(err, &refusal)
}

// Accepts is nil when the core at bin loads every active config that the
// installed one loads.
func (c *CoreCheck) Accepts(bin string) error {
	return eachActiveConfig(c.cfg, func(data []byte) error {
		refused := checkCore(c.ctx, bin, data)
		if refused == nil {
			return nil
		}
		if !rejected(refused) {
			return fmt.Errorf("%w: downloaded core: %w", xraycore.ErrCheckInconclusive, refused)
		}
		old, asked := c.before[string(data)]
		if c.before == nil {
			old = checkCore(c.ctx, c.installed, data)
			// A fresh install has nothing to preserve. Only a genuinely
			// absent binary qualifies, not a missing file in the test itself.
			if errors.Is(old, os.ErrNotExist) {
				if _, err := os.Stat(c.installed); os.IsNotExist(err) {
					return nil
				}
			}
		} else if !asked {
			return fmt.Errorf("%w: active config changed during replacement", xraycore.ErrCheckInconclusive)
		}
		if rejected(old) {
			return nil
		}
		if old != nil {
			return fmt.Errorf("%w: installed core: %w", xraycore.ErrCheckInconclusive, old)
		}
		return refused
	})
}

// CoreLoads is what the core at bin says about the first active profile that it
// refuses to run, or nil: for telling the operator about a tunnel that will not
// start, whoever is to blame for it.
func CoreLoads(ctx context.Context, cfg *config.Config, bin string) error {
	return eachActiveConfig(cfg, func(data []byte) error { return checkCore(ctx, bin, data) })
}

func checkCore(ctx context.Context, bin string, data []byte) error {
	c, cancel := context.WithTimeout(ctx, coreCheckTimeout)
	defer cancel()
	return validateCore(c, bin, data, nil)
}

// eachActiveConfig calls check with the production config of every active slot,
// up to the first error, which it returns with the name of the profile.
func eachActiveConfig(cfg *config.Config, check func(data []byte) error) error {
	var tun *config.TunInboundOptions
	if cfg.TunTransport.Enabled {
		tun = &config.TunInboundOptions{Name: xrayctl.TunProbeDevice, MTU: cfg.TunTransport.TunMTU()}
	}
	slots := []*config.Profile{cfg.Primary()}
	if cfg.BackupIndex != cfg.PrimaryIndex {
		slots = append(slots, cfg.Backup())
	}
	for _, p := range slots {
		if p == nil {
			continue
		}
		sidecar := 0
		if p.Protocol == "naive" {
			sidecar = naiveProdPort(cfg)
		}
		data, err := productionConfig(cfg, *p, "", tun, sidecar)
		if err != nil {
			continue // a profile we cannot render is not the core's doing
		}
		if err := check(data); err != nil {
			return fmt.Errorf("profile %q: %w", p.Remark, err)
		}
	}
	return nil
}
