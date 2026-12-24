package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// coreChoiceEnv points the CLI at a config and a core of its own and saves cfg.
// base is where the vendored builds come from; load reads the config back.
func coreChoiceEnv(t *testing.T, cfg *config.Config, base string) (bin string, load func() *config.Config) {
	t.Helper()
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	bin = filepath.Join(dir, "xray")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_BINARY", bin)
	t.Setenv("KEENETIC_XRAY_CORE", "vendored")
	t.Setenv("KEENETIC_XRAY_CORE_BASE_URL", base)
	if err := cfg.Save(configFile); err != nil {
		t.Fatal(err)
	}
	return bin, func() *config.Config {
		t.Helper()
		got, err := config.Load(configFile)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
}

func withActive(network string) *config.Config {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{{UUID: "a", Address: "10.0.0.2", Port: 443, Network: network,
		Security: "none", Encryption: "none", Remark: "home", Path: "/x"}}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 0
	return cfg
}

// fakeCore is a script that answers like an xray binary: `version` with the
// given version and build, `run -test` by accepting or refusing the config.
func fakeCore(version, build string, accepts bool) string {
	verdict := "echo 'Configuration OK.'"
	if !accepts {
		verdict = "echo 'Failed to start: main: unknown config id: x'; exit 23"
	}
	return fmt.Sprintf("#!/bin/sh\ncase $1 in\nversion) echo 'Xray %s (Xray, Penetrates Everything.) %s (go1.27.5 linux/arm64)' ;;\nrun) %s ;;\nesac\n",
		version, build, verdict)
}

// fakeRelease serves core as the only build of tag.
func fakeRelease(t *testing.T, tag, core string) (base string) {
	t.Helper()
	name := fmt.Sprintf("xray-%s-linux-%s", tag, runtime.GOARCH)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + tag + "/" + name:
			fmt.Fprint(w, core)
		case "/" + tag + "/" + name + ".sha256":
			fmt.Fprintf(w, "%x  %s\n", sha256.Sum256([]byte(core)), name)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func needsScripts(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake cores are shell scripts")
	}
}

func TestCmdEnsureXrayCore_SuperliteThatCannotServeIsRefusedAndNotSaved(t *testing.T) {
	tun := withActive("tcp")
	tun.TunTransport.Enabled = true
	for _, tc := range []struct {
		name string
		cfg  *config.Config
		args []string
		says []string
	}{
		{"a profile it cannot carry", withActive("ws"), nil, []string{"WebSocket", `"home"`}},
		{"a transport it has no code for", tun, nil, []string{"TUN transport"}},
		{"a tag from before it", withActive("tcp"), []string{"--tag=v26.11.9"}, []string{"v26.11.9", xraycore.SuperliteSince}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, load := coreChoiceEnv(t, tc.cfg, "http://127.0.0.1:0")
			err := run(append([]string{"internal", "ensure-xray-core", "--flavor=superlite"}, tc.args...))
			if err == nil {
				t.Fatal("no error")
			}
			for _, want := range append(tc.says, "--flavor=lite") {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
			if got := load(); got.XrayCoreFlavor != "" || got.XrayCoreTag != "" {
				t.Errorf("saved flavor %q, tag %q: a choice that cannot work must not be stored", got.XrayCoreFlavor, got.XrayCoreTag)
			}
		})
	}
}

// A preference stored earlier must never leave the router without a core: where
// superlite cannot serve, lite is fetched, and the preference stays for later.
func TestCmdEnsureXrayCore_AStoredSuperliteGivesWayToLite(t *testing.T) {
	needsScripts(t)
	for _, tc := range []struct {
		name, network, tag string
	}{
		{"no superlite build of the pinned tag", "tcp", "v26.11.9"},
		{"a profile it cannot carry", "ws", xraycore.DefaultTag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// installed only if lite was asked for: another flavor's banner is refused
			lite := fakeCore(strings.TrimPrefix(tc.tag, "v"), "lite-676eaf6", true)
			cfg := withActive(tc.network)
			cfg.XrayCoreFlavor = xraycore.FlavorSuperlite
			if tc.tag != xraycore.DefaultTag {
				cfg.XrayCoreTag = tc.tag
			}
			bin, load := coreChoiceEnv(t, cfg, fakeRelease(t, tc.tag, lite))
			if err := run([]string{"internal", "ensure-xray-core"}); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(bin); err != nil || string(got) != lite {
				t.Errorf("installed core = %q (%v), want the lite one", got, err)
			}
			if got := load(); got.XrayCoreFlavor != xraycore.FlavorSuperlite {
				t.Errorf("XrayCoreFlavor = %q, want the preference kept", got.XrayCoreFlavor)
			}
		})
	}
}

// The choice is saved before the download, so that a router that is offline now
// gets it later. One whose core refuses this router's config must not come back
// on every update.
func TestCmdEnsureXrayCore_ARefusedChoiceIsTakenBack(t *testing.T) {
	needsScripts(t)
	cfg := withActive("tcp")
	cfg.XrayCoreTag, cfg.XrayCoreFlavor = "v26.11.9", "lite"
	installed := fakeCore("26.11.9", "lite-676eaf6", true)
	bin, load := coreChoiceEnv(t, cfg, fakeRelease(t, "v26.10.31", fakeCore("26.10.31", "676eaf6", false)))
	if err := os.WriteFile(bin, []byte(installed), 0o755); err != nil {
		t.Fatal(err)
	}

	err := run([]string{"internal", "ensure-xray-core", "--tag=v26.10.31", "--flavor=full"})
	if err == nil || !strings.Contains(err.Error(), "unknown config id") {
		t.Fatalf("err = %v, want what the refused core said", err)
	}
	if got := load(); got.XrayCoreTag != "v26.11.9" || got.XrayCoreFlavor != "lite" {
		t.Errorf("stored tag %q, flavor %q, want v26.11.9 and lite back", got.XrayCoreTag, got.XrayCoreFlavor)
	}
	if got, _ := os.ReadFile(bin); string(got) != installed {
		t.Error("the working core was replaced")
	}
}
