package main

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// tightFlash is the free space on /opt below which the wizard recommends a small
// core: a full one and its successor, side by side for an update, take ~24 MB.
const tightFlash = 25 << 20

// flashRoom is the free space on /opt. A variable for the tests.
var flashRoom = func() (int64, error) { return diskspace.Room(optPath(), tightFlash) }

// coreOption is a line of the wizard's core menu.
type coreOption struct {
	tag, flavor string // what it stores in the config; tag "" is the default one
	text        string
	blocked     string // why it cannot serve this router, "" when it can
}

// args are the arguments of ensureXrayCore for switching cfg to o. A tag that is
// named is downloaded again whatever is installed, so only what differs is.
func (o coreOption) args(cfg *config.Config) []string {
	var args []string
	if o.flavor != cfg.XrayCoreFlavor {
		args = append(args, "--flavor="+o.flavor)
	}
	if o.tag != cfg.XrayCoreTag {
		args = append(args, "--tag="+cmp.Or(o.tag, "stable"))
	}
	return args
}

// coreOptions is what the wizard offers, and which of it this router is set to
// already (-1 for a pin that is not on the list).
func coreOptions(cfg *config.Config) (opts []coreOption, current int) {
	obstacle := botcontrol.SuperliteObstacle(cfg, "")
	opts = []coreOption{
		{"", xraycore.FlavorFull, "полное " + xraycore.DefaultTag + " — всё, что умеет программа", ""},
		{"", xraycore.FlavorLite, "облегчённое " + xraycore.DefaultTag + " — умеет то же самое, но на две пятых меньше: где мало места или памяти", ""},
		{"", xraycore.FlavorSuperlite, "супер-лёгкое " + xraycore.DefaultTag + " — вдвое с лишним меньше полного, но только VLESS (TCP и XHTTP, с REALITY, TLS или без) и NaiveProxy", obstacle},
		{xraycore.PreviousTag, cfg.XrayCoreFlavor, "прежнее " + xraycore.PreviousTag + " — если ссылка старая и на новом ядре не работает", ""},
	}
	if xraycore.PrereleaseTag != "" {
		opts = append(opts, coreOption{xraycore.PrereleaseTag, cfg.XrayCoreFlavor, "пререлизное " + xraycore.PrereleaseTag + " — новее, но менее обкатано", ""})
	}

	flavor := cfg.XrayCoreFlavor
	if flavor == "" { // nothing chosen: a small core stays small, see xraycore.Ensure
		flavor = xraycore.FlavorFull
		if line, err := xraycore.CachedVersion(xrayBinaryPath()); err == nil && xraycore.IsSmall(xraycore.FlavorOf(line)) {
			flavor = xraycore.FlavorOf(line)
		}
	}
	if flavor == xraycore.FlavorSuperlite && obstacle != "" {
		flavor = xraycore.FlavorLite
	}
	for i, o := range opts {
		if o.tag == cfg.XrayCoreTag && (o.tag != "" || o.flavor == flavor) {
			return opts, i
		}
	}
	return opts, -1
}

// askXrayCore shows the core menu and returns the arguments for the answer. Enter
// is what the router is set to -- on a tight flash with no core on it yet, the
// biggest one that fits, which ensureXrayCore finds out; asked again, after a core
// that did not work out, it is "leave it", and ok is false.
func askXrayCore(reader *bufio.Reader, cfg *config.Config, again bool) (args []string, ok bool) {
	opts, current := coreOptions(cfg)
	fmt.Printf("\nКакое ядро xray поставить (сейчас: %s):\n", coreSummary(cfg))
	for i, o := range opts {
		if o.blocked != "" {
			o.text = "супер-лёгкое — не подойдёт: " + o.blocked
		}
		fmt.Printf("  %d) %s\n", i+1, o.text)
	}
	enter := "оставить " + cfg.XrayCoreTag
	if free, err := flashRoom(); err == nil && free < tightFlash {
		fmt.Printf("  На %s свободно всего %d МБ — лучше одно из небольших.\n", optPath(), free>>20)
		if _, err := xraycore.CachedVersion(xrayBinaryPath()); err != nil && cfg.XrayCoreTag == "" && cfg.XrayCoreFlavor == "" {
			enter, current = "самое большое из тех, что поместятся", -1
		}
	}
	if current >= 0 {
		enter = strconv.Itoa(current + 1)
	}
	prompt := "[Enter — " + enter + "] > "
	if again {
		prompt = "[номер — поставить другое, Enter — дальше] > "
	}
	for {
		fmt.Print(prompt)
		line, _ := reader.ReadString('\n')
		choice := strings.TrimSpace(line)
		if choice == "" {
			return nil, !again
		}
		n, err := strconv.Atoi(choice)
		switch {
		case err != nil || n < 1 || n > len(opts):
			fmt.Println("  нет такого пункта")
		case opts[n-1].blocked != "":
			fmt.Println("  не подойдёт:", opts[n-1].blocked)
		case n-1 == current:
			return nil, true
		default:
			return opts[n-1].args(cfg), true
		}
	}
}

// installCore puts in place the core that args ask ensureXrayCore for; refused is
// what it says about a config of this router that it does not take. A variable, so
// that the tests of the wizard download nothing.
var installCore = func(cfg *config.Config, args []string) (refused, err error) {
	if _, err := ensureXrayCoreFor(cfg, args); err != nil {
		return nil, err
	}
	return failover.CoreLoads(context.Background(), cfg, xrayBinaryPath()), nil
}

// installerCoreEnv is how install.sh hands down --xray-core=, --xray-core-tag=,
// --xray-core-flavor=, --lite and --superlite.
var installerCoreEnv = []string{"KEENETIC_XRAY_CORE", "KEENETIC_XRAY_CORE_TAG", "KEENETIC_XRAY_CORE_FLAVOR"}

// promptXrayCore asks which xray-core this router should run and puts it in
// place. After the links, because they decide whether superlite can serve, and
// before the transport, because the TUN one asks the core whether it knows it.
// What install.sh was told counts as the answer. Nothing is downloaded when the
// right core is there.
func promptXrayCore(reader *bufio.Reader, cfg *config.Config) {
	ask := true
	for _, name := range installerCoreEnv {
		ask = ask && os.Getenv(name) == ""
	}
	for again := false; ; again = true {
		var args []string
		if ask {
			var ok bool
			if args, ok = askXrayCore(reader, cfg, again); !ok {
				return
			}
		}
		fmt.Println("  проверяю ядро, если надо — скачиваю…")
		refused, err := installCore(cfg, args)
		// The choice went into the file through cfg, which is saved again further on.
		// One that could not be saved, or was taken back, is not the choice.
		if saved, lerr := config.Load(configPath()); lerr == nil {
			cfg.XrayCoreTag, cfg.XrayCoreFlavor = saved.XrayCoreTag, saved.XrayCoreFlavor
		}
		switch {
		case err != nil:
			fmt.Println("  не вышло:", cmp.Or(botcontrol.CoreTrouble(err), err))
		case refused != nil:
			fmt.Println("  ⚠️ ядро стоит, но не принимает конфиг этого роутера, туннель на нём не поднимется. Ответ ядра:", refused)
			fmt.Println("     Попробуй другое. Если не берёт ни новое, ни прежнее, дело в самой ссылке.")
		default:
			return
		}
		// From here on it is the menu that decides.
		ask = true
		for _, name := range installerCoreEnv {
			os.Unsetenv(name)
		}
	}
}

// coreSummary is the installed core in a few words, with the pin when there is
// one.
func coreSummary(cfg *config.Config) string {
	line, err := xraycore.CachedVersion(xrayBinaryPath())
	if err != nil {
		return "не установлено"
	}
	s := botcontrol.CoreVersionLabel(line)
	if cfg.XrayCoreTag != "" {
		s += ", закреплено " + cfg.XrayCoreTag
	}
	return s
}
