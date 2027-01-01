package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

func TestCmdAgent_ConfigureEnableDisable(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	tokenFile := filepath.Join(dir, "token.secret")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", tokenFile)

	if err := run([]string{"agent", "configure", "https://vps.example.com:8443", "router-1", "deadbeef", "s3cr3t"}); err != nil {
		t.Fatalf("agent configure: %v", err)
	}

	cfg, err := config.Load(configFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Agent.ControlServerURL != "https://vps.example.com:8443" || cfg.Agent.RouterID != "router-1" || cfg.Agent.FingerprintSHA256 != "deadbeef" {
		t.Errorf("Agent config = %+v", cfg.Agent)
	}
	if cfg.Agent.Enabled {
		t.Error("Agent should not be enabled by configure alone")
	}

	tokenBytes, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatalf("reading token file: %v", err)
	}
	if string(tokenBytes) != "s3cr3t\n" {
		t.Errorf("token file contents = %q, want %q", tokenBytes, "s3cr3t\n")
	}
	if runtime.GOOS != "windows" { // POSIX mode bits aren't meaningful on Windows; the agent only runs on Linux
		info, err := os.Stat(tokenFile)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("token file mode = %o, want 0600", perm)
		}
	}

	if err := run([]string{"agent", "enable"}); err != nil {
		t.Fatalf("agent enable: %v", err)
	}
	cfg, _ = config.Load(configFile)
	if !cfg.Agent.Enabled {
		t.Error("Agent should be enabled after `agent enable`")
	}

	if err := run([]string{"agent", "disable"}); err != nil {
		t.Fatalf("agent disable: %v", err)
	}
	cfg, _ = config.Load(configFile)
	if cfg.Agent.Enabled {
		t.Error("Agent should be disabled after `agent disable`")
	}

	if err := run([]string{"agent", "status"}); err != nil {
		t.Fatalf("agent status: %v", err)
	}
}

// TestCmdAgent_ConfigureWithoutFingerprintEnablesCleanly is the 3-arg
// form (no fingerprint -- CA-trust mode via a domain with an ACME-issued
// certificate, see internal/botcontrol's autocert support). Enable must
// succeed too: a stale "fingerprint required" check here would let
// `configure` pass but then block `enable` right after, contradicting
// the 3-arg form configure itself accepts.
func TestCmdAgent_ConfigureWithoutFingerprintEnablesCleanly(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	tokenFile := filepath.Join(dir, "token.secret")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", tokenFile)

	if err := run([]string{"agent", "configure", "https://vps.example.com:8443", "router-1", "s3cr3t"}); err != nil {
		t.Fatalf("agent configure (3-arg): %v", err)
	}

	cfg, err := config.Load(configFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Agent.ControlServerURL != "https://vps.example.com:8443" || cfg.Agent.RouterID != "router-1" {
		t.Errorf("Agent config = %+v", cfg.Agent)
	}
	if cfg.Agent.FingerprintSHA256 != "" {
		t.Errorf("FingerprintSHA256 = %q, want empty for the 3-arg CA-trust form", cfg.Agent.FingerprintSHA256)
	}

	if err := run([]string{"agent", "enable"}); err != nil {
		t.Fatalf("agent enable after fingerprint-less configure: %v", err)
	}
	cfg, _ = config.Load(configFile)
	if !cfg.Agent.Enabled {
		t.Error("Agent should be enabled")
	}
}

func TestCmdAgent_ConfigureBadArgCount(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(dir, "config.json"))
	for _, args := range [][]string{
		{"agent", "configure"},
		{"agent", "configure", "url"},
		{"agent", "configure", "url", "id"},
		{"agent", "configure", "url", "id", "fp", "token", "extra"},
	} {
		if err := run(args); err == nil {
			t.Errorf("run(%v) expected a usage error", args)
		}
	}
}

func TestCmdAgent_EnableWithoutConfigureErrors(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(dir, "config.json"))

	if err := run([]string{"agent", "enable"}); err == nil {
		t.Error("expected error enabling an unconfigured agent")
	}
}

// The agent is no longer Full-gated -- it enables fine on Mini.
func TestCmdAgent_EnableAllowedOnMiniVariant(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", filepath.Join(dir, "token.secret"))

	if err := run([]string{"agent", "configure", "https://vps.example.com:8443", "router-1", "deadbeef", "s3cr3t"}); err != nil {
		t.Fatalf("agent configure: %v", err)
	}
	if err := run([]string{"variant", "set", "mini"}); err != nil {
		t.Fatalf("variant set mini: %v", err)
	}
	if err := run([]string{"agent", "enable"}); err != nil {
		t.Fatalf("agent enable on mini: %v", err)
	}

	cfg, err := config.Load(configFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Agent.Enabled {
		t.Error("Agent.Enabled should be true after enable on mini")
	}
}

func TestLoadAgentOptions_MissingTokenFile(t *testing.T) {
	cfg := config.Default()
	cfg.Agent.ControlServerURL = "https://x"
	cfg.Agent.RouterID = "r"
	cfg.Agent.FingerprintSHA256 = "ab"
	cfg.Agent.TokenFile = "/this/does/not/exist"

	if _, err := loadAgentOptions(cfg); err == nil {
		t.Error("expected error for a missing token file")
	}
}

// The token goes with every request, so an address that is not https gives the
// router away to whoever is on the path. Refused when it is set, when the agent
// is switched on, and when the daemon starts it.
func TestCmdAgent_ControlServerMustBeHTTPS(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", filepath.Join(t.TempDir(), "agent.token"))
	if err := config.Default().Save(configFile); err != nil {
		t.Fatal(err)
	}

	for _, addr := range []string{"http://vps.example.com:8443", "vps.example.com:8443", "ftp://vps.example.com", "https://", ""} {
		if err := run([]string{"agent", "configure", addr, "router-1", "deadbeef", "s3cr3t"}); err == nil {
			t.Errorf("configure %q: accepted", addr)
		}
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agent.ControlServerURL != "" || cfg.Agent.TokenFile != "" {
		t.Errorf("a refused address left its traces in the config: %+v", cfg.Agent)
	}

	// One that got into config.json some other way.
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Agent.ControlServerURL, cfg.Agent.RouterID, cfg.Agent.TokenFile = "http://vps.example.com:8443", "router-1", tokenFile
	if err := cfg.Save(configFile); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"agent", "enable"}); err == nil {
		t.Error("enable: accepted with an http address in the config")
	}
	if _, err := loadAgentOptions(cfg); err == nil {
		t.Error("the daemon would have started the agent against an http address")
	}

	cfg.Agent.ControlServerURL = "HTTPS://vps.example.com:8443"
	if _, err := loadAgentOptions(cfg); err != nil {
		t.Errorf("an https address was refused: %v", err)
	}
}

// The token and the settings it belongs to are two files. When the second one
// is not saved the first one used to stay: the new server's token next to the
// old server's address, which neither server takes.
func TestCmdAgent_ConfigureThatIsNotSavedLeavesTheTokenAlone(t *testing.T) {
	for _, tc := range []struct {
		name string
		old  string // the token file before; "" for none
	}{
		{"a router that had an agent", "the-old-token\n"},
		{"a router that had none", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configFile := filepath.Join(dir, "config.json")
			tokenFile := filepath.Join(dir, "token.secret")
			t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
			t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", tokenFile)

			// A config that is read and cannot be saved: one of its profiles
			// does not validate, as a profile from before some check does not.
			cfg := config.Default()
			cfg.Agent.ControlServerURL, cfg.Agent.RouterID = "https://old.example.com", "router-old"
			cfg.Profiles = []config.Profile{{Remark: "p", Address: "h.example.com", Port: 443, UUID: "u", Network: "tcp", Security: "none"}}
			cfg.PrimaryIndex = 0
			if err := cfg.Save(configFile); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(configFile)
			if err != nil {
				t.Fatal(err)
			}
			broken := strings.Replace(string(raw), `"port": 443`, `"port": 0`, 1)
			if broken == string(raw) {
				t.Fatal("the port was not found in the saved config")
			}
			if err := os.WriteFile(configFile, []byte(broken), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.old != "" {
				if err := os.WriteFile(tokenFile, []byte(tc.old), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			err = run([]string{"agent", "configure", "https://new.example.com", "router-new", "the-new-token"})
			if err == nil {
				t.Fatal("agent configure saved a config that does not validate")
			}

			got, readErr := os.ReadFile(tokenFile)
			switch {
			case tc.old == "" && !os.IsNotExist(readErr):
				t.Errorf("a token file was left behind: %q, %v", got, readErr)
			case tc.old != "" && string(got) != tc.old:
				t.Errorf("token file = %q, want the old one back (%q)", got, tc.old)
			}
			after, err := os.ReadFile(configFile)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != broken {
				t.Error("config.json was written to")
			}
		})
	}
}

// A token that is there and cannot be read could not be put back either, if
// the settings then failed to save. Nothing is written over it.
// Two `agent configure` are kept apart by a lock and by nothing else. Where
// the lock file cannot be made the command used to go on without one, and
// nobody was told.
func TestCmdAgent_ConfigureDoesNotGoOnWithoutItsLock(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the lock is a file on Linux alone")
	}
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	tokenFile := filepath.Join(dir, "token.secret")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", tokenFile)
	// Something that is no file where a lock file goes: that of the settings,
	// and that of the token file, which two with a settings file each share.
	for _, lock := range []string{configFile + ".agent.lock", tokenFile + ".agent.lock"} {
		if err := os.Mkdir(lock, 0o755); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"agent", "configure", "https://vps.example.com:8443", "router-1", "s3cr3t"})
		if err == nil || !strings.Contains(err.Error(), filepath.Base(lock)) {
			t.Fatalf("agent configure without %s: %v, want a refusal that names it", filepath.Base(lock), err)
		}
		for _, p := range []string{tokenFile, configFile} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("without %s, %s was written all the same (%v)", filepath.Base(lock), filepath.Base(p), err)
			}
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
	}

	// A token file named as the first lock goes by: two locks all the same,
	// and not one that the command waits for itself to let go of.
	named := filepath.Join(dir, "named", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", named)
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", named+".agent")
	if err := run([]string{"agent", "configure", "https://vps.example.com:8443", "router-1", "s3cr3t"}); err != nil {
		t.Fatalf("agent configure with a token file named as its lock is: %v", err)
	}
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", tokenFile)

	// And with no directory for the settings yet, which a first configure
	// finds: it makes one, as the save at its end would.
	fresh := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", fresh)
	if err := run([]string{"agent", "configure", "https://vps.example.com:8443", "router-1", "s3cr3t"}); err != nil {
		t.Fatalf("agent configure with no directory for the settings yet: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("the settings were not saved: %v", err)
	}
}

func TestCmdAgent_ConfigureStopsAtATokenItCannotRead(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	tokenFile := filepath.Join(dir, "token.secret")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_AGENT_TOKEN_FILE", tokenFile)
	// A link to itself: it reads as an error that is not "no such file", for
	// root as well, and a write beside it with a rename would go through.
	if err := os.Symlink(tokenFile, tokenFile); err != nil {
		t.Skip("cannot make a link here:", err)
	}

	err := run([]string{"agent", "configure", "https://new.example.com", "router-new", "the-new-token"})
	if err == nil || !strings.Contains(err.Error(), tokenFile) {
		t.Fatalf("err = %v, want a refusal that names the token file", err)
	}
	if to, lerr := os.Readlink(tokenFile); lerr != nil || to != tokenFile {
		t.Errorf("what was at the token's path was replaced (readlink: %q, %v)", to, lerr)
	}
	if _, serr := os.Stat(configFile); !os.IsNotExist(serr) {
		t.Errorf("the settings were saved all the same (stat: %v)", serr)
	}
}
