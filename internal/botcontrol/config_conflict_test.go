package botcontrol

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// A command over SSH that saves while a command of the bot is at work: the
// bot's save does not undo it. The chat is told to repeat the command, and
// the repeat works on what is in the file now.
func TestRouterHandler_DoesNotSaveOverWhatTheCLISavedMeanwhile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	load := func() *config.Config {
		t.Helper()
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	h := &RouterHandler{Config: load(), ConfigPath: path}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{"2080", "2081"}}); err != nil {
		t.Fatalf("a command with nobody else about: %v", err)
	}

	// The bot's command has read the config; before it saves, `profile add`
	// over SSH does.
	cli := load()
	cli.Profiles = append(cli.Profiles, config.Profile{
		Remark: "added over SSH", Address: "ssh.example", Port: 443, UUID: "u", Network: "tcp", Security: "none", Encryption: "none",
	})
	if err := cli.Save(path); err != nil {
		t.Fatal(err)
	}
	h.Config.XrayAccessLog = true
	err := h.saveConfig()
	if !errors.Is(err, config.ErrChangedMeanwhile) || !strings.Contains(err.Error(), "повторите") {
		t.Fatalf("the bot's save: %v, want it refused and the chat told to repeat", err)
	}
	if got := load(); len(got.Profiles) != 1 || got.XrayAccessLog {
		t.Fatalf("the file: %d profile(s), access log %v; want what the CLI saved", len(got.Profiles), got.XrayAccessLog)
	}

	// The next command works on the file as it is, and saves.
	if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{"3080", "3081"}}); err != nil {
		t.Fatalf("the command after the refused one: %v", err)
	}
	got := load()
	if len(got.Profiles) != 1 || got.Failover.SOCKSPort != 3080 {
		t.Errorf("after it: %d profile(s), SOCKS port %d; want the CLI's profile and the bot's ports", len(got.Profiles), got.Failover.SOCKSPort)
	}
	if got.XrayAccessLog {
		t.Error("what the refused command changed in memory was written out by the next one")
	}

	// And a save over SSH right after one of the bot's: the bot's next command
	// reads it. (The bot used to note what the file looked like a moment after
	// its own save; a save that fell in between passed for the bot's, and every
	// command from then on was refused.)
	cli = load()
	cli.Profiles = append(cli.Profiles, config.Profile{
		Remark: "one more", Address: "ssh2.example", Port: 443, UUID: "u2", Network: "tcp", Security: "none", Encryption: "none",
	})
	if err := cli.Save(path); err != nil {
		t.Fatal(err)
	}
	for _, ports := range [][]string{{"4080", "4081"}, {"5080", "5081"}} {
		if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: ports}); err != nil {
			t.Fatalf("a command after a save over SSH: %v", err)
		}
	}
	if got := load(); len(got.Profiles) != 2 || got.Failover.SOCKSPort != 5080 {
		t.Errorf("after it: %d profile(s), SOCKS port %d; want both of the CLI's profiles and the bot's ports", len(got.Profiles), got.Failover.SOCKSPort)
	}
}
