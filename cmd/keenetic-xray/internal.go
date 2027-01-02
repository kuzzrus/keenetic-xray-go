package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/mcpadmin"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/dnsupstream"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/install"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
	"github.com/kuzzrus/keenetic-xray-go/internal/l7capture"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// cmdInternal dispatches the hidden subcommands the .ipk's postinst/prerm
// scripts call -- not meant for interactive use.
func cmdInternal(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: keenetic-xray internal {postinst-setup|needs-setup|prerm-cleanup|ensure-xray-core|ensure-naive-core|self-rollback|watchdog-restart-hook|stop-leftovers|fetch|sha256} [args]")
	}
	switch args[0] {
	case "mcp-serve":
		return mcpadmin.Serve(context.Background(), configPath())
	case "postinst-setup":
		return cmdPostinstSetup()
	case "needs-setup":
		return cmdNeedsSetup()
	case "prerm-cleanup":
		return cmdPrermCleanup(args[1:])
	case "ensure-xray-core":
		return cmdEnsureXrayCore(args[1:])
	case "ensure-naive-core":
		return cmdEnsureNaiveCore(args[1:])
	case "self-rollback":
		return cmdSelfRollback(args[1:])
	case "watchdog-restart-hook":
		return cmdWatchdogRestartHook(args[1:])
	case "stop-leftovers":
		return cmdStopLeftovers()
	case "fetch":
		return cmdFetch(args[1:])
	case "sha256":
		return cmdSHA256(args[1:])
	default:
		return fmt.Errorf("unknown internal subcommand %q", args[0])
	}
}

// cmdEnsureXrayCore is ensureXrayCore for postinst and for typing by hand: it
// adds what a core it has just put in place says about this router's config. A
// tunnel that will not start is no reason to call the install failed, but the
// operator should not have to find it in the daemon's log.
func cmdEnsureXrayCore(args []string) error {
	src, err := ensureXrayCore(args)
	if err != nil || src == "existing" {
		return err
	}
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	if refused := failover.CoreLoads(context.Background(), cfg, xrayBinaryPath()); refused != nil {
		fmt.Println("⚠️ " + coreRefusesMessage(cfg, refused))
	}
	return nil
}

// coreRefusesMessage is what to say about an installed core that does not take
// the config of this router.
func coreRefusesMessage(cfg *config.Config, refused error) string {
	s := fmt.Sprintf("ядро стоит, но не принимает конфиг этого роутера, туннель на нём не поднимется. Ответ ядра: %v", refused)
	if cfg.XrayCoreTag != xraycore.PreviousTag {
		s += "\n   Если ссылка старая, попробуй прежнее ядро: keenetic-xray internal ensure-xray-core --tag=" + xraycore.PreviousTag
	}
	return s
}

// ensureXrayCore installs a runnable xray-core binary if one isn't
// already present: the vendored, size-optimised build from this project's
// releases by default, or `opkg install xray-core` as the fallback. It returns
// where the core came from, "existing" for one that was left as it is.
//
//	--prefer=vendored|entware   force one install path (also KEENETIC_XRAY_CORE)
//	--tag=vX.Y.Z | stable       switch this router onto a specific vendored
//	                            tag (also KEENETIC_XRAY_CORE_TAG). "stable"
//	                            (or the current DefaultTag) clears the pin.
//	                            An explicit --tag persists to config and
//	                            forces a reinstall even if a core already
//	                            runs; without it this only fills a gap.
//	--force                     reinstall although a core already runs, as
//	                            --tag does, with what is stored: what the
//	                            bot's "reinstall" comes to when the core has
//	                            to be replaced with the daemon stopped.
//	--flavor=auto|full|lite|superlite
//	                            which published build of the tag to run (also
//	                            KEENETIC_XRAY_CORE_FLAVOR): "lite" is the same
//	                            core cut down to what keenetic-xray uses -- about
//	                            two fifths smaller, for tight flash and RAM;
//	                            "superlite" runs VLESS over TCP and XHTTP only
//	                            and is less than half the size. It persists like
//	                            --tag and replaces an installed core of another
//	                            flavor; "auto" clears it (any installed core is
//	                            kept). The small ones are vendored-only.
//
// Where superlite cannot serve this router, --flavor=superlite is refused, while
// one from the environment -- install.sh --superlite, said before the links were
// known -- is stored and gives way to lite, like any stored one.
//
// A router without a core and without a flavor chosen gets the biggest build that
// its flash has room for.
func ensureXrayCore(args []string) (src string, err error) {
	cfg, err := config.Load(configPath())
	if err != nil {
		return "", err
	}
	return ensureXrayCoreFor(cfg, args)
}

// ensureXrayCoreFor is ensureXrayCore for a caller that holds the config and saves
// it again afterwards, which is the setup wizard. The choice is saved through cfg:
// saved through a config of its own, it would leave cfg a copy of a file that is no
// more, and Save refuses such a copy (config.ErrChangedMeanwhile).
func ensureXrayCoreFor(cfg *config.Config, args []string) (src string, err error) {
	prefer := os.Getenv("KEENETIC_XRAY_CORE")
	tagArg := os.Getenv("KEENETIC_XRAY_CORE_TAG")
	flavorArg := os.Getenv("KEENETIC_XRAY_CORE_FLAVOR")
	strict, force := false, false
	for _, a := range args {
		switch {
		case a == "--force":
			force = true
		case strings.HasPrefix(a, "--prefer="):
			prefer = strings.TrimPrefix(a, "--prefer=")
		case strings.HasPrefix(a, "--tag="):
			tagArg = strings.TrimPrefix(a, "--tag=")
		case strings.HasPrefix(a, "--flavor="):
			flavorArg, strict = strings.TrimPrefix(a, "--flavor="), true
		}
	}

	// Validate everything first, then save once: a bad second argument must
	// not leave the first one half-recorded.
	tag := cfg.XrayCoreTag
	explicit := tagArg != ""
	if explicit {
		tag = strings.TrimSpace(tagArg)
		if tag == "stable" || tag == xraycore.DefaultTag {
			tag = "" // clear the pin, back to the default
		}
		if !config.ValidXrayCoreTag(tag) {
			example := xraycore.PrereleaseTag
			if example == "" { // nothing newer than the default on offer
				example = xraycore.DefaultTag
			}
			return "", fmt.Errorf("--tag %q: want a release tag like %s, or \"stable\"", tagArg, example)
		}
	}

	flavor := cfg.XrayCoreFlavor
	if flavorArg != "" {
		flavor = strings.TrimSpace(flavorArg)
		if flavor == "auto" {
			flavor = "" // no preference: keep whatever core runs
		}
		if !config.ValidXrayCoreFlavor(flavor) {
			return "", fmt.Errorf("--flavor %q: want auto, full, lite or superlite", flavorArg)
		}
	}
	// only an explicit request conflicts: a stored flavor must not make a repair
	// with --prefer=entware fail for good (Ensure ignores the flavor there)
	if flavorArg != "" && xraycore.IsSmall(flavor) && prefer == "entware" {
		return "", fmt.Errorf("--flavor %s needs this project's own core build: opkg only has the full one, so it can't be combined with --prefer=entware", flavor)
	}

	// Superlite does not exist for every tag and does not run every config. A
	// stored preference is applied on every update, and would keep the router from
	// ever getting another core if it did not give way.
	fetch, why := botcontrol.FlavorToFetch(cfg, xrayBinaryPath(), tag, flavor)
	if why != "" {
		if strict && flavor == xraycore.FlavorSuperlite {
			return "", fmt.Errorf("--flavor=superlite: %s; подойдёт --flavor=lite", why)
		}
		fmt.Printf("супер-лёгкое ядро не подойдёт, %s: беру облегчённое\n", why)
	}

	prevTag, prevFlavor := cfg.XrayCoreTag, cfg.XrayCoreFlavor
	if (explicit && tag != cfg.XrayCoreTag) || (flavorArg != "" && flavor != cfg.XrayCoreFlavor) {
		if explicit {
			cfg.XrayCoreTag = tag
		}
		if flavorArg != "" {
			cfg.XrayCoreFlavor = flavor
		}
		if err := cfg.Save(configPath()); err != nil {
			return "", fmt.Errorf("saving the xray-core choice: %w", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	check := failover.CoreAccepts(ctx, cfg, xrayBinaryPath())
	src, err = installXrayCore(ctx, xraycore.Options{
		Dest:    xrayBinaryPath(),
		Prefer:  prefer,
		Tag:     tag,
		Flavor:  fetch,
		Smaller: botcontrol.SmallerFlavors(cfg, tag),
		Instead: func(to string, why *xraycore.FlashTightError) {
			fmt.Println(botcontrol.SteppedDown(fetch, to, why))
			fetch = to
		},
		Force:         explicit || force,
		BaseURL:       os.Getenv("KEENETIC_XRAY_CORE_BASE_URL"), // "" -> the real release URL; overridable for a fork or tests
		Accepts:       check.Accepts,
		BeforeRemoval: check.Remember,
	})
	if v, old := xraycore.TooOld(xrayBinaryPath()); old {
		fmt.Fprintf(os.Stderr, "keenetic-xray: %s\n", coreTooOldMessage(v))
	}
	if err != nil {
		// A failed download is worth another try with the same choice, which is why
		// it was saved first. A core that refuses this router's config is not, nor
		// one that it has no room for.
		var refused *xraycore.ConfigRefusedError
		hopeless := errors.As(err, &refused) || botcontrol.CoreTooBig(err) != nil
		if hopeless && (cfg.XrayCoreTag != prevTag || cfg.XrayCoreFlavor != prevFlavor) {
			cfg.XrayCoreTag, cfg.XrayCoreFlavor = prevTag, prevFlavor
			if serr := cfg.Save(configPath()); serr != nil {
				fmt.Fprintf(os.Stderr, "keenetic-xray: restoring the xray-core choice: %v\n", serr)
			}
		}
		return "", fmt.Errorf("ensuring xray-core: %w", err)
	}
	shown := tag
	if shown == "" {
		shown = xraycore.DefaultTag
	}
	if fetch != "" {
		shown += ", " + fetch
	}
	fmt.Printf("xray-core ready (%s, %s) at %s\n", src, shown, xrayBinaryPath())
	return src, nil
}

// coreTooOldMessage is what to say about an installed core that cannot read the
// config this build writes: the download that would have replaced it failed, or
// opkg owns it.
func coreTooOldMessage(v string) string {
	return fmt.Sprintf("the installed xray-core %s is older than %s and cannot read the config this version writes, so the tunnel will not start -- replace it: keenetic-xray internal ensure-xray-core --tag=stable", v, xraycore.OldestCore)
}

// installXrayCore is a variable so that a test can have a flash of any size.
var installXrayCore = xraycore.Ensure

func installPaths() install.Paths {
	return install.Paths{
		ConfigDir:  filepath.Dir(configPath()),
		ConfigFile: configPath(),
		LibDir:     filepath.Dir(productionConfigPath()),
		LogDir:     logDir(),
		RunDir:     runDir(),
	}
}

func cmdPostinstSetup() error {
	if err := install.PostinstSetup(installPaths()); err != nil {
		return err
	}
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	// Proxy0 is on by default; install.sh --no-proxy0 sets this env.
	if os.Getenv("KEENETIC_XRAY_NO_PROXY0") != "" && cfg.Proxy0.Enabled {
		cfg.Proxy0.Enabled = false
		if err := cfg.Save(configPath()); err != nil {
			return err
		}
	}
	fmt.Printf("keenetic-xray installed (variant: %s, proxy0: %v)\n", cfg.Variant, cfg.Proxy0.Enabled)
	if len(cfg.Profiles) == 0 {
		fmt.Println("run `keenetic-xray setup` to configure your VLESS profiles")
	}

	// Best-effort, on by default: rc.func doesn't respawn a crashed
	// daemon on its own (unlike the control-server's systemd unit,
	// Restart=on-failure). A cron dependency missing/unstartable just
	// means no watchdog, same as ensure-xray-core's own best-effort
	// framing above -- not fatal to the install.
	if err := install.EnsureCron(); err != nil {
		fmt.Println("warning: could not ensure a cron daemon is running, the watchdog won't fire:", err)
	}
	if err := install.SetWatchdogCron(cronFilePath(), watchdogScriptPath(), initScript, watchdogLogPath(), true); err != nil {
		fmt.Println("warning: could not install the watchdog cron entry:", err)
	}
	return nil
}

// cmdNeedsSetup is a pure yes/no predicate for postinst's shell script
// (INST-01), tested the normal Unix way: `if keenetic-xray internal
// needs-setup; then <run the wizard>; fi`. Exits 0 (no message) if
// cfg.Profiles is empty -- interactive setup is still needed -- or
// silently 1 (via silentExitCode, not a reported failure) otherwise.
//
// This can't be answered by checking whether config.json exists:
// PostinstSetup (called moments earlier in the same postinst run)
// unconditionally writes an empty skeleton config if none exists yet,
// so by the time postinst used to check `[ -f "$CONFIG_FILE" ]`, the
// file was already always there -- true on a genuinely fresh install
// with no profiles configured, not just on a real upgrade. That made
// the interactive-wizard branch dead code for the plain `curl|sh`
// install path.
func cmdNeedsSetup() error {
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	if len(cfg.Profiles) == 0 {
		return nil
	}
	return silentExitCode(1)
}

func cmdPrermCleanup(args []string) error {
	purge := len(args) > 0 && args[0] == "--purge"
	// opkg removes packaged files with the package, but a stale copy left
	// by a botched removal would keep SIGUSR1'ing a non-existent PID --
	// drop the ndm hooks (netfilter.d + ifipchanged.d + ifstatechanged.d)
	// explicitly on any prerm.
	for _, h := range ndmHookPaths() {
		_ = os.Remove(h)
	}
	// INST-05: same "explicitly on any prerm" reasoning as the ndm hooks
	// above, not gated on --purge -- a plain (non-purge) `opkg remove`
	// used to leave the watchdog cron entry (*/2 * * * *) invoking a now-
	// deleted binary forever. Safe unconditionally because postinst
	// already force-installs this entry on every install/upgrade
	// regardless of prior state ("on by default"), so removing it here
	// is a harmless tear-down-and-rebuild for an upgrade, and the actual
	// fix for a real removal. Local cron file, no ndmc/purge needed.
	if err := install.SetWatchdogCron(cronFilePath(), watchdogScriptPath(), initScript, watchdogLogPath(), false); err != nil {
		fmt.Println("warning: could not remove the watchdog cron entry:", err)
	}
	if purge && keenetic.Available() {
		// Remove this project's DNS-route object-groups + routes (only the
		// keenetic-xray-* prefixed ones -- the operator's own web-UI lists
		// are never touched). Best-effort: a router that can't do this
		// still gets the package removed.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := keenetic.ClearRoutes(ctx); err != nil {
			fmt.Println("warning: could not clear DNS routes:", err)
		}
		// Drop the forwarded-TCP MSS-clamp rule we own (tagged
		// keenetic-xray-mss); a router without iptables is a no-op.
		if err := keenetic.ClearMSSClamp(ctx); err != nil {
			fmt.Println("warning: could not clear the MSS-clamp rule:", err)
		}
		// Remove the in-router WireGuard transport interface (found by
		// its keenetic-xray-wg marker; hand-made WG tunnels are untouched).
		if err := keenetic.ClearWGTransport(ctx); err != nil {
			fmt.Println("warning: could not remove the WG-transport interface:", err)
		}
		// Same for the OpkgTun transport interface (keenetic-xray-tun marker;
		// an operator's own OpkgTun interface is untouched).
		if err := keenetic.ClearTunTransport(ctx); err != nil {
			fmt.Println("warning: could not remove the TUN-transport interface:", err)
		}
		// Drop the secure-DNS upstreams we manage (catalogue IPs/URLs only;
		// a hand-added upstream is untouched).
		if _, err := keenetic.ClearDNS(ctx, dnsupstream.AllTLSIPs(), dnsupstream.AllDoHURLs()); err != nil {
			fmt.Println("warning: could not clear secure-DNS upstreams:", err)
		}
		// INST-05: adaptive routing's REDIRECT/ipset rule and L7 SNI's
		// NFLOG capture rule were never wired into any cleanup path at
		// all -- only the CLI/bot's own on/off commands touched them.
		// Left in place, they'd keep matching traffic and feeding it
		// (or a now-nonexistent NFLOG listener) after the package -- and
		// the xray-core dokodemo-door inbound they redirect into -- is
		// gone.
		if err := adaptiveroute.ClearRedirect(ctx); err != nil {
			fmt.Println("warning: could not clear the adaptive-route REDIRECT rule:", err)
		}
		if err := l7capture.ClearRules(ctx); err != nil {
			fmt.Println("warning: could not clear the L7 SNI capture rule:", err)
		}
		// The Proxy interface itself: down first, then its health check
		// -- see purgeProxy0 for why that order.
		purgeProxy0(ctx)
	}
	return install.PrermCleanup(installPaths(), purge)
}
