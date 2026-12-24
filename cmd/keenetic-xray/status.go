package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/addons"
	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/health"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// checkProxy0 verifies Keenetic's Proxy interface actually forwards to
// the port Xray listens on.
func checkProxy0(cfg *config.Config, check func(bool, string)) {
	if !keenetic.Available() {
		check(false, "proxy0 enabled but ndmc is not available -- run on the router")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	iface := cfg.Proxy0.Interface
	if iface == "" {
		iface = "Proxy0"
	}
	host, port, ok, err := keenetic.Proxy0Upstream(ctx, iface)
	if err != nil {
		check(false, fmt.Sprintf("reading %s upstream: %v", iface, err))
		return
	}
	if !ok {
		check(false, fmt.Sprintf("%s has no upstream -- run: keenetic-xray proxy0 set", iface))
		return
	}
	check(port == cfg.Proxy0Port(),
		fmt.Sprintf("%s upstream %s:%d matches the inbound port %d", iface, host, port, cfg.Proxy0Port()))
}

// xrayCoreVersion returns the first line of `<xray> version`, e.g.
// "Xray 26.3.27 (Xray, Penetrates Everything.) ...".
func xrayCoreVersion() (string, error) {
	return xraycore.Version(xrayBinaryPath())
}

func cmdStatus(args []string) error {
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	// This CLI status and RouterHandler.status (internal/botcontrol,
	// what the bot's 📊 Статус and the heartbeat actually see) are two
	// independent implementations with their own field sets -- this line
	// exists so `keenetic-xray status` over SSH answers "what version am
	// I on" too, the same first line the bot-facing one already has,
	// instead of operators needing daemon.log's post-update lines to find
	// out (that gap is exactly what surfaced this).
	fmt.Printf("agent: %s\n", version.String())
	fmt.Printf("variant: %s\n", cfg.Variant)
	fmt.Printf("profiles: %d\n", len(cfg.Profiles))
	if p := cfg.Primary(); p != nil {
		fmt.Printf("primary: %s (%s:%d)\n", p.Remark, p.Address, p.Port)
	} else {
		fmt.Println("primary: not set")
	}
	if b := cfg.Backup(); b != nil {
		fmt.Printf("backup: %s (%s:%d)\n", b.Remark, b.Address, b.Port)
	} else {
		fmt.Println("backup: not set")
	}
	if cfg.Subscription != nil {
		fmt.Printf("subscription: %s\n", cfg.Subscription.URL)
	}
	fmt.Printf("agent enabled: %v\n", cfg.Agent.Enabled)
	fmt.Printf("proxy0: %v\n", cfg.Proxy0.Enabled)
	if t := cfg.TunTransport; t.Enabled {
		fmt.Printf("tun-transport: on (%s)\n", firstNonEmptyStr(t.Iface, "no interface yet"))
	}
	if line, err := xrayCoreVersion(); err != nil {
		fmt.Printf("xray-core: not installed (%v)\n", err)
	} else {
		fmt.Printf("xray-core: %s\n", line)
	}
	if cfg.Failover.QualitySweepEnabled() {
		if block := health.StatusLines(health.Load(qualityStatePath()), time.Now()); block != "" {
			fmt.Println(block)
		}
	}
	fmt.Println("note: this reports saved configuration, not live daemon state (no IPC layer yet)")
	return nil
}

func cmdDoctor(args []string) error {
	cfg, err := config.Load(configPath())
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	problems := 0
	check := func(ok bool, msg string) {
		if ok {
			fmt.Println("[ok]  ", msg)
		} else {
			fmt.Println("[FAIL]", msg)
			problems++
		}
	}

	check(len(cfg.Profiles) > 0, "at least one profile configured")
	check(cfg.Primary() != nil, "primary profile selected")
	check(cfg.Backup() != nil, "backup profile selected")
	if err := cfg.Validate(); err != nil {
		check(false, fmt.Sprintf("config validates: %v", err))
	} else {
		check(true, "config validates")
	}

	if line, err := xrayCoreVersion(); err != nil {
		check(false, fmt.Sprintf("xray-core runnable at %s (%v) -- run: keenetic-xray internal ensure-xray-core", xrayBinaryPath(), err))
	} else if v, old := xraycore.TooOld(xrayBinaryPath()); old {
		check(false, coreTooOldMessage(v))
	} else {
		check(true, "xray-core: "+line)
		if why := botcontrol.SuperliteTrouble(cfg, xrayBinaryPath()); why != "" {
			check(false, why)
		}
	}

	if cfg.Proxy0.Enabled {
		checkProxy0(cfg, check)
	}
	checkProxy0Health(cfg, check) // enabled or not -- see proxy0InUse
	checkTunTransport(cfg, check)

	if cfg.RCI.Enabled {
		if _, _, err := rciProbe(cfg.RCI.BaseURL(), cfg.RCI.Token); err != nil {
			next := "keenetic-xray rci probe"
			if errors.Is(err, keenetic.ErrRCIAuth) {
				next = "keenetic-xray rci token <токен>"
			}
			check(false, fmt.Sprintf("RCI reachable at %s (%v) -- run: %s", cfg.RCI.BaseURL(), err, next))
		} else {
			check(true, "RCI reachable at "+cfg.RCI.BaseURL())
		}
	}

	// Local DNS resolvers (unbound / dnscrypt): a listening port isn't
	// enough -- query it.
	dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Second)
	for _, r := range addons.ResolverHealth(dctx) {
		if r.Resolves {
			check(true, fmt.Sprintf("%s resolves on 127.0.0.1:%d", r.ID, r.Port))
		} else {
			check(false, fmt.Sprintf("%s installed but not resolving on 127.0.0.1:%d (%s)", r.ID, r.Port, r.Detail))
		}
	}
	dcancel()

	if free, err := diskspace.FreeBytes(optPath()); err != nil {
		fmt.Println("[warn] could not determine free disk space:", err)
	} else {
		fmt.Printf("[info] free space at %s: %d MB\n", optPath(), free/1024/1024)
	}

	if problems > 0 {
		return fmt.Errorf("%d problem(s) found", problems)
	}
	fmt.Println("all checks passed")
	return nil
}
