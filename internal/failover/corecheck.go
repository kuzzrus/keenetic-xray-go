package failover

import (
	"context"
	"fmt"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// coreCheckTimeout bounds one `xray run -test`: unpacking the binary and
// building the instance takes a few seconds on the slowest routers.
const coreCheckTimeout = 45 * time.Second

// validateCore is a variable so tests can stand in for the cores.
var validateCore = xrayctl.ValidateConfigData

// productionConfig renders the config the production instance runs profile
// with. listen is the host of the socks/http inbounds ("" = loopback) and
// sidecarSOCKS the naive sidecar's port, 0 when profile needs none.
func productionConfig(cfg *config.Config, profile config.Profile, listen string, tun *config.TunInboundOptions, sidecarSOCKS int) ([]byte, error) {
	return config.GenerateXrayConfig(config.XrayConfigOptions{
		SOCKSPort:    cfg.Failover.SOCKSPort,
		HTTPPort:     cfg.Failover.HTTPPort,
		ListenHost:   listen,
		Outbound:     profile,
		XHTTPMode:    cfg.XHTTPMode,
		WG:           wgInboundOpts(cfg),
		Tun:          tun,
		Transparent:  transparentInboundOpts(cfg),
		SidecarSOCKS: sidecarSOCKS,
		AccessLog:    cfg.XrayAccessLog, // pretest and the quality sweep never log connections
	})
}

// CoreAccepts returns the check behind xraycore.Options.Accepts: does a core
// about to be installed load the configs this build would start it with -- one
// per active slot? installed is the core it would replace. It is run only when
// the new one refuses, to tell "this core dropped something we write" from a
// profile no core would take (a mistyped REALITY key, say): the latter is not
// the new core's fault, and must not pin the router to the old one.
func CoreAccepts(ctx context.Context, cfg *config.Config, installed string) func(bin string) error {
	check := func(bin string, data []byte) error {
		c, cancel := context.WithTimeout(ctx, coreCheckTimeout)
		defer cancel()
		return validateCore(c, bin, data, nil)
	}
	return func(bin string) error {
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
			refused := check(bin, data)
			if refused == nil || check(installed, data) != nil {
				continue
			}
			return fmt.Errorf("profile %q: %w", p.Remark, refused)
		}
		return nil
	}
}
