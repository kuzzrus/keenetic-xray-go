package main

import (
	"fmt"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// cmdFailover reads or tunes the health-check/failover knobs -- e.g. a
// single flaky server that only warrants a longer failures_required
// instead of hand-editing config.json.
func cmdFailover(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: keenetic-xray failover {show|set <key> <value>}")
	}
	switch args[0] {
	case "show":
		return failoverShow()
	case "set":
		return failoverSet(args[1:])
	default:
		return fmt.Errorf("unknown failover subcommand %q", args[0])
	}
}

func failoverShow() error {
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	fmt.Println(cfg.Failover.TunablesText())
	return nil
}

func failoverSet(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: keenetic-xray failover set <key> <value>")
	}
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	if err := cfg.Failover.SetTunable(args[0], args[1]); err != nil {
		return err
	}
	if err := cfg.Save(configPath()); err != nil {
		return err
	}
	fmt.Printf("%s = %s\n", args[0], args[1])
	if config.TunableNeedsRestart(args[0]) {
		// The daemon is still told, so that its copy of the config agrees with
		// the file and its next save does not put the old value back. What a
		// reload cannot do is apply it, and "applied on the fly" is not the
		// thing to print.
		signalDaemonReload()
		fmt.Printf("сохранено — применится после перезапуска демона:  %s restart\n", initScript)
		return nil
	}
	applyDaemonChange(nil, false)
	return nil
}
