package botcontrol

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
)

// TestReloadRace_ConcurrentSIGHUPAndBotCommands is CFG-01's regression
// test: it stresses the ConfigReload handoff itself under -race, using
// the real post-fix wiring -- RouterHandler.Config is a fully independent
// *config.Config from Daemon's own cfg, exactly like cmd/keenetic-xray's
// cmdDaemon now constructs them (a second config.Load, never the same
// pointer). One goroutine simulates rapid SIGHUP reloads, mirroring
// main.go's own handler: an independent object for the daemon side via
// Daemon.ReloadConfig, and a *separate* independent object Store()d into
// ConfigReload for the bot side -- never the same object passed to both,
// which is itself part of what this test guards (see ConfigReload's own
// doc comment for why reusing one object for both would reintroduce a
// narrower race). Another goroutine dispatches Handle calls that mutate
// config directly (setPorts), the same way a live bot command would.
// go test -race must find nothing.
func TestReloadRace_ConcurrentSIGHUPAndBotCommands(t *testing.T) {
	d := newTestDaemon(t)
	ctx := context.Background()

	profiles := []config.Profile{testProfile("primary", "primary.invalid"), testProfile("backup", "backup.invalid")}
	botCfg := config.Default()
	botCfg.Profiles = profiles
	botCfg.PrimaryIndex, botCfg.BackupIndex = 0, 1
	h := &RouterHandler{Daemon: d, Config: botCfg, ConfigPath: filepath.Join(t.TempDir(), "config.json")}

	stop := time.Now().Add(1 * time.Second)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for time.Now().Before(stop) {
			daemonFresh := config.Default()
			daemonFresh.Profiles = profiles
			daemonFresh.PrimaryIndex, daemonFresh.BackupIndex = 0, 1
			d.ReloadConfig(ctx, daemonFresh)

			botFresh := config.Default()
			botFresh.Profiles = profiles
			botFresh.PrimaryIndex, botFresh.BackupIndex = 0, 1
			h.ConfigReload.Store(botFresh)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for time.Now().Before(stop) {
			i++
			p1 := strconv.Itoa(1090 + i%50)
			p2 := strconv.Itoa(2090 + i%50)
			_, _ = h.Handle(ctx, Command{Action: ActionSetPorts, Args: []string{p1, p2}})
		}
	}()

	wg.Wait()
}

// The other half of CFG-01: after a reload the daemon's config must not lead
// back into the bot's. ReloadConfig copied the fields, and Profiles with them
// as a slice -- one array for both. The bot then replaced a profile in it
// (UpsertProfile, when a source link brings the same server again) while the
// daemon was reading that very profile to write xray's config. go test -race
// must find nothing here either.
func TestReloadRace_BotReplacesAProfileTheDaemonIsReading(t *testing.T) {
	d := newTestDaemon(t)
	ctx := context.Background()

	botCfg := config.Default()
	botCfg.Profiles = []config.Profile{testProfile("primary", "primary.invalid"), testProfile("backup", "backup.invalid")}
	botCfg.PrimaryIndex, botCfg.BackupIndex = 0, 1

	stop := time.Now().Add(1 * time.Second)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() { // the bot: changes its own config, then hands it over, as rebindXray does
		defer wg.Done()
		for i := 0; time.Now().Before(stop); i++ {
			p := testProfile("primary "+strconv.Itoa(i), "primary.invalid")
			if at := botCfg.UpsertProfile(p); at != 0 {
				t.Errorf("UpsertProfile put the same server at %d, want it replaced in place", at)
				return
			}
			d.ReloadConfig(ctx, botCfg)
		}
	}()

	wg.Add(1)
	go func() { // the daemon: reads the primary's profile whenever it starts xray on it
		defer wg.Done()
		for time.Now().Before(stop) {
			_ = d.ForceSwitch(ctx, failover.RolePrimary)
		}
	}()

	wg.Wait()
}

// What was saved to config.json behind the bot's back must outlive the bot's
// next save. `profile add` over SSH tells nobody, and the bot used to write its
// own copy of the whole config over it with the next button pressed.
func TestRouterHandler_KeepsWhatWasSavedBehindItsBack(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "config.json")
	onDisk := config.Default()
	onDisk.Profiles = []config.Profile{testProfile("primary", "primary.invalid"), testProfile("backup", "backup.invalid")}
	onDisk.PrimaryIndex, onDisk.BackupIndex = 0, 1
	if err := onDisk.Save(path); err != nil {
		t.Fatal(err)
	}
	botCfg, err := config.Load(path) // as cmdDaemon hands it to the handler
	if err != nil {
		t.Fatal(err)
	}
	h := &RouterHandler{Daemon: newTestDaemon(t), Config: botCfg, ConfigPath: path}

	cli := func(name string) { // `keenetic-xray profile add`: load, change, save, and not a word to the daemon
		t.Helper()
		c, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		c.Profiles = append(c.Profiles, testProfile(name, name+".invalid"))
		if err := c.Save(path); err != nil {
			t.Fatal(err)
		}
	}
	bot := func(socks, http string) {
		t.Helper()
		if _, err := h.Handle(ctx, Command{Action: ActionSetPorts, Args: []string{socks, http}}); err != nil {
			t.Fatalf("set ports %s %s: %v", socks, http, err)
		}
	}
	profiles := func() []string {
		t.Helper()
		c, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, p := range c.Profiles {
			names = append(names, p.Remark)
		}
		return names
	}

	cli("before the bot's first command")
	bot("1091", "2091")
	cli("between two of them")
	bot("1092", "2092")
	bot("1093", "2093") // and its own saves are not news to it

	want := []string{"primary", "backup", "before the bot's first command", "between two of them"}
	if got := profiles(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("profiles on disk after the bot's saves: %q, want %q", got, want)
	}
	if c, _ := config.Load(path); c.Failover.SOCKSPort != 1093 {
		t.Errorf("SOCKS port on disk = %d, want the bot's last, 1093", c.Failover.SOCKSPort)
	}
}

// The copy that comes with a SIGHUP was read when the signal came. A command of
// the bot that was running then has saved since, and taking the copy as it is
// put the bot back to before its own change: the file looked "as we left it",
// and the next save wrote the old copy over it.
func TestRouterHandler_AReloadNoticeOlderThanItsOwnSave(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "config.json")
	onDisk := config.Default()
	onDisk.Profiles = []config.Profile{testProfile("primary", "primary.invalid"), testProfile("backup", "backup.invalid")}
	onDisk.PrimaryIndex, onDisk.BackupIndex = 0, 1
	if err := onDisk.Save(path); err != nil {
		t.Fatal(err)
	}
	botCfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	h := &RouterHandler{Daemon: newTestDaemon(t), Config: botCfg, ConfigPath: path}
	setPorts := func(socks, http string) {
		t.Helper()
		if _, err := h.Handle(ctx, Command{Action: ActionSetPorts, Args: []string{socks, http}}); err != nil {
			t.Fatalf("set ports %s %s: %v", socks, http, err)
		}
	}

	stale, err := config.Load(path) // what the SIGHUP handler read...
	if err != nil {
		t.Fatal(err)
	}
	setPorts("1091", "2091")    // ...while this command was on its way to its save
	h.ConfigReload.Store(stale) // and hands over once the command is done
	if _, err := h.Handle(ctx, Command{Action: ActionStatus}); err != nil {
		t.Fatalf("status: %v", err)
	}
	if got := h.Config.Failover.SOCKSPort; got != 1091 {
		t.Fatalf("SOCKS port the bot holds after the late notice = %d, want its own 1091", got)
	}
	setPorts("1091", "2092")
	if c, _ := config.Load(path); c.Failover.SOCKSPort != 1091 || c.Failover.HTTPPort != 2092 {
		t.Errorf("ports on disk = %d/%d, want 1091/2092", c.Failover.SOCKSPort, c.Failover.HTTPPort)
	}
}
