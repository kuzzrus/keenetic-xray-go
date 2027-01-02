package botcontrol

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// coreSwapLog is where the detached swap writes what it did.
const coreSwapLog = "/tmp/keenetic-xray-core-swap.log"

// tightCoreSwap is updateCore's answer when the flash cannot hold the old and
// the new core together (a router with ~22 MB). The download is then staged in
// RAM, but the running xray keeps the old file's space, so the swap has to
// happen with the daemon stopped: stop, `internal ensure-xray-core` (which also
// saves the tag and flavor), start -- in a detached shell, because the agent is
// part of the daemon that gets stopped, so the result cannot be reported back.
// Without room in RAM there is nothing to do but say so.
func (h *RouterHandler) tightCoreSwap(t *xraycore.FlashTightError, tag, flavor string, tagGiven, flavorGiven bool) (string, error) {
	if !t.InUse {
		return "", fmt.Errorf("мало места, чтобы заменить ядро: на флеш-памяти свободно %.1f МБ (старое и новое ядро вместе не помещаются), а скачать новое во временную память тоже негде (свободно %.1f МБ). Освободите место в /tmp или на /opt и повторите",
			float64(t.Free)/(1<<20), float64(t.RAMFree)/(1<<20))
	}
	if h.InitScript == "" {
		return "", fmt.Errorf("мало флеш-памяти, ядро нельзя заменить на ходу, а init-скрипт не задан: остановите демон вручную, выполните `keenetic-xray internal ensure-xray-core` и запустите его снова")
	}
	bin, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("путь к агенту: %w", err)
	}
	run := h.swapCoreFn
	if run == nil {
		run = startDetachedShell
	}
	if err := run(coreSwapScript(h.InitScript, bin, tag, flavor, tagGiven, flavorGiven)); err != nil {
		return "", fmt.Errorf("запуск замены ядра: %w", err)
	}
	return fmt.Sprintf("На роутере мало флеш-памяти: старое и новое ядро вместе не помещаются, а работающий xray держит место старого. "+
		"Запускаю замену с остановкой демона — он пропадёт примерно на минуту и вернётся сам (ход: %s). Проверьте /status.", coreSwapLog), nil
}

func startDetachedShell(script string) error {
	c := exec.Command("sh", "-c", script)
	detach(c)
	if err := c.Start(); err != nil {
		return err
	}
	go func() { _ = c.Wait() }() // reap the shell if we outlive it
	return nil
}

// coreSwapScript is the shell run by tightCoreSwap: stop the daemon, let go of
// the old core, replace it, start again. The start runs whatever happened
// before it, so a failed swap never leaves the router without its daemon. The
// tag and the flavor are passed only when the command named them ("stable"
// clears the pin, "auto" the flavor): what is stored the CLI reads itself, and
// it takes a stored superlite that cannot serve for lite, but refuses one that
// it is asked for. The rest is what updateCore asked of Ensure before it found
// the flash tight: the core is replaced although one runs (left to itself the
// CLI only fills a gap, and a "reinstall" would stop the daemon for nothing),
// and by this project's build alone.
func coreSwapScript(initScript, agentBin, tag, flavor string, tagGiven, flavorGiven bool) string {
	args := " --prefer=vendored --force"
	if flavorGiven {
		args += " --flavor=" + cmp.Or(flavor, "auto")
	}
	if tagGiven {
		args += " --tag=" + cmp.Or(tag, "stable")
	}
	return fmt.Sprintf("( sleep 3; %s stop; sleep 2; %s internal ensure-xray-core%s; %s start ) >%s 2>&1",
		shQuote(initScript), shQuote(agentBin), args, shQuote(initScript), coreSwapLog)
}

// shQuote single-quotes s for sh.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
