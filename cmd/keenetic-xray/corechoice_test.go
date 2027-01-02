package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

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
		{"a profile it cannot carry", withActive("ws"), nil, []string{"WebSocket", "«home»"}},
		{"a transport it has no code for", tun, nil, []string{"TUN-транспорта"}},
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
// superlite cannot serve, lite is fetched, and the preference stays for later. So
// does one that install.sh was given before anybody knew the links.
func TestCmdEnsureXrayCore_AStoredSuperliteGivesWayToLite(t *testing.T) {
	needsScripts(t)
	for _, tc := range []struct {
		name, network, tag string
		installer          bool
	}{
		{"no superlite build of the pinned tag", "tcp", "v26.11.9", false},
		{"a profile it cannot carry", "ws", xraycore.DefaultTag, false},
		{"install.sh --superlite", "ws", xraycore.DefaultTag, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// installed only if lite was asked for: another flavor's banner is refused
			lite := fakeCore(strings.TrimPrefix(tc.tag, "v"), "lite-676eaf6", true)
			cfg := withActive(tc.network)
			if !tc.installer {
				cfg.XrayCoreFlavor = xraycore.FlavorSuperlite
			}
			if tc.tag != xraycore.DefaultTag {
				cfg.XrayCoreTag = tc.tag
			}
			bin, load := coreChoiceEnv(t, cfg, fakeRelease(t, tc.tag, lite))
			if tc.installer {
				t.Setenv("KEENETIC_XRAY_CORE_FLAVOR", "superlite")
			}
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

// Left to itself the command only fills a gap: a core that runs stays. --force is
// for the bot's "reinstall" on a flash too small for two cores, where the swap is
// this command, run with the daemon stopped.
func TestCmdEnsureXrayCore_ForceReplacesACoreThatRuns(t *testing.T) {
	needsScripts(t)
	version := strings.TrimPrefix(xraycore.DefaultTag, "v")
	installed, published := fakeCore(version, "676eaf6", true), fakeCore(version, "0000000", true)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, installed},
		{[]string{"--force"}, published},
	} {
		bin, _ := coreChoiceEnv(t, withActive("tcp"), fakeRelease(t, xraycore.DefaultTag, published))
		if err := os.WriteFile(bin, []byte(installed), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := run(append([]string{"internal", "ensure-xray-core"}, tc.args...)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(bin); err != nil || string(got) != tc.want {
			t.Errorf("args %q: the core in place is the published one: %v (%v)", tc.args, string(got) == published, err)
		}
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

// With no choice stored, a superlite core stays only for as long as it can serve.
// Otherwise neither an update nor picking lite in the wizard, which shows it as
// what the router is set to, would ever replace it.
func TestCmdEnsureXrayCore_AnUnpinnedSuperliteGivesWayToo(t *testing.T) {
	needsScripts(t)
	for _, args := range [][]string{nil, {"--flavor=auto"}} {
		lite := fakeCore(strings.TrimPrefix(xraycore.DefaultTag, "v"), "lite-676eaf6", true)
		bin, load := coreChoiceEnv(t, withActive("ws"), fakeRelease(t, xraycore.DefaultTag, lite))
		installedCore(t, strings.TrimPrefix(xraycore.DefaultTag, "v"), "superlite-676eaf6.2")
		if err := run(append([]string{"internal", "ensure-xray-core"}, args...)); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(bin); string(got) != lite {
			t.Errorf("%v: installed core = %q, want lite", args, got)
		}
		if got := load().XrayCoreFlavor; got != "" {
			t.Errorf("%v: stored flavor = %q, want none", args, got)
		}
	}
}

// A core that does not take this router's config is installed all the same when
// there is no better one, and whoever runs the command hears about it.
func TestCmdEnsureXrayCore_SaysThatTheNewCoreRefusesTheConfig(t *testing.T) {
	needsScripts(t)
	for _, tc := range []struct {
		name, tag string
		accepts   bool
		says      []string
		not       []string
	}{
		{"it takes the config", xraycore.DefaultTag, true, nil, []string{"⚠️"}},
		{"it does not", xraycore.DefaultTag, false, []string{"не принимает конфиг", "unknown config id", "--tag=" + xraycore.PreviousTag}, nil},
		{"nor does the previous one", xraycore.PreviousTag, false, []string{"не принимает конфиг"}, []string{"--tag="}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := fakeCore(strings.TrimPrefix(tc.tag, "v"), "676eaf6", tc.accepts)
			bin, _ := coreChoiceEnv(t, withActive("tcp"), fakeRelease(t, tc.tag, core))
			out := captureStdout(t, func() {
				if err := run([]string{"internal", "ensure-xray-core", "--tag=" + tc.tag}); err != nil {
					t.Errorf("a tunnel that will not start is not a failed install: %v", err)
				}
			})
			if got, _ := os.ReadFile(bin); string(got) != core {
				t.Errorf("installed core = %q\n%s", got, out)
			}
			for _, want := range tc.says {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
			for _, bad := range tc.not {
				if strings.Contains(out, bad) {
					t.Errorf("the output must not say %q:\n%s", bad, out)
				}
			}
		})
	}
}

// superliteRouter is a router with a superlite core in place, a TCP profile in
// both slots and a WebSocket one next to it. Its ndmc refuses every command:
// nothing here may get that far.
func superliteRouter(t *testing.T) (load func() *config.Config) {
	t.Helper()
	cfg := withActive("tcp")
	ws := cfg.Profiles[0]
	ws.UUID, ws.Network, ws.Remark = "b", "ws", "веб"
	cfg.Profiles = append(cfg.Profiles, ws)
	load = wizardEnv(t, cfg, "")
	installedCore(t, "26.12.22", "superlite-676eaf6.2")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ndmc"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return load
}

const wsVLESSURI = "vless://44444444-5555-6666-7777-888888888888@ws.example.com:443?type=ws&security=none&path=%2Fx#ws-node"

// On a superlite core nothing may be switched on that it has no code for: the
// answer says what is missing and which core to take first.
func TestSuperliteCore_RefusesWhatItCannotRun(t *testing.T) {
	for _, tc := range []struct {
		name  string
		do    func() error
		lacks string
	}{
		{"subscription set-primary", func() error { return run([]string{"subscription", "set-primary", "1"}) }, "WebSocket"},
		{"subscription set-backup", func() error { return run([]string{"subscription", "set-backup", "1"}) }, "WebSocket"},
		{"setup --from", func() error { return run([]string{"setup", "--yes", "--no-proxy0", "--from", wsVLESSURI}) }, "WebSocket"},
		{"the TUN transport", func() error { return run([]string{"transport", "tun", "on"}) }, "TUN-транспорта"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			load := superliteRouter(t)
			before := load()
			err := tc.do()
			if err == nil || !strings.Contains(err.Error(), tc.lacks) || !strings.Contains(err.Error(), "--flavor=lite") {
				t.Errorf("err = %v, want one that names %s and the way out", err, tc.lacks)
			}
			if after := load(); !reflect.DeepEqual(after, before) {
				t.Errorf("the config was changed anyway:\n%+v\nwas\n%+v", after, before)
			}
		})
	}

	// The package's own setup runs before its core step, which then takes lite.
	t.Run("setup --from in postinst", func(t *testing.T) {
		load := superliteRouter(t)
		t.Setenv("KEENETIC_XRAY_POSTINST", "1")
		if err := run([]string{"setup", "--yes", "--no-proxy0", "--from", wsVLESSURI}); err != nil {
			t.Fatal(err)
		}
		if got := load(); got.Primary() == nil || got.Primary().Remark != "ws-node" {
			t.Errorf("primary = %+v, want the link installed", got.Primary())
		}
	})
}

// The WireGuard transport is missing in the first superlite build only, and the
// way out of there is the build that took its place, not another flavor.
func TestSuperliteCore_OnlyTheFirstBuildRefusesTheWireGuardTransport(t *testing.T) {
	for build, refuses := range map[string]bool{"superlite-676eaf6": true, "superlite-676eaf6.2": false} {
		load := superliteRouter(t)
		installedCore(t, "26.12.22", build)
		err := run([]string{"transport", "wg", "on"}) // where the core allows it, ndmc fails
		if err == nil || strings.Contains(err.Error(), "--flavor=superlite") != refuses {
			t.Errorf("%s: err = %v, want the core named as the reason: %v", build, err, refuses)
		}
		if load().WGTransport.Enabled {
			t.Errorf("%s: the transport was switched on", build)
		}
	}
}

func TestSuperliteCore_TheEditorAndTheTransportMenuRefuseToo(t *testing.T) {
	for _, item := range []string{"1", "2"} {
		t.Run("slot "+item, func(t *testing.T) {
			load := superliteRouter(t)
			out := captureStdout(t, func() {
				if err := runSetup(strings.NewReader(item+"\n"+wsVLESSURI+"\n\n"), setupOpts{}); err != nil {
					t.Error(err)
				}
			})
			if !strings.Contains(out, "нет WebSocket") {
				t.Errorf("the output does not say why:\n%s", out)
			}
			if got := load(); got.Primary().Remark != "home" || got.Backup().Remark != "home" || got.PrimarySource != nil || got.BackupSource != nil {
				t.Errorf("the slot was changed anyway: %+v", got)
			}
		})
	}

	t.Run("transport", func(t *testing.T) {
		load := superliteRouter(t)
		installedCore(t, "26.12.22", "superlite-676eaf6") // the build that has neither
		cfg := load()
		out := captureStdout(t, func() {
			promptTransport(bufio.NewReader(strings.NewReader("3\n5\n4\n")), cfg, setupOpts{})
		})
		for _, want := range []string{"не было WG-транспорта", "нет TUN-транспорта"} {
			if !strings.Contains(out, want) {
				t.Errorf("the output lacks %q:\n%s", want, out)
			}
		}
		if cfg.WGTransport.Enabled || cfg.TunTransport.Enabled {
			t.Error("the transport was switched on")
		}
	})
}

// A refresh takes whatever the provider now has, so it can only say that the
// core has to go -- by hand, on its own and in the doctor.
func TestSuperliteCore_ARefreshSaysThatItNoLongerFits(t *testing.T) {
	const trouble = "нет WebSocket, а это нужно активному профилю «веб»"
	load := superliteRouter(t)
	srv := newSubServer(t, strings.Replace(wsVLESSURI, "ws-node", "%D0%B2%D0%B5%D0%B1", 1)+"\n")
	cfg := load()
	cfg.Subscription = &config.Subscription{URL: srv.URL}
	if err := cfg.Save(configPath()); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"subscription", "refresh"}, {"doctor"}} {
		out := captureStdout(t, func() { _ = run(args) })
		if !strings.Contains(out, trouble) || !strings.Contains(out, "--flavor=lite") {
			t.Errorf("%v does not say it:\n%s", args, out)
		}
	}

	r := &autoRefresher{logf: t.Logf, now: time.Now}
	res, err := r.attempt(context.Background(), load())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), trouble) {
		t.Errorf("notes = %q, want the trouble among them", res.Notes)
	}
}

// stubFlash gives the core command a flash that the full core does not fit on: it
// answers with what xraycore.Ensure does for room for the named builds only.
func stubFlash(t *testing.T, fits ...string) (installed *string) {
	t.Helper()
	installed = new(string)
	old := installXrayCore
	t.Cleanup(func() { installXrayCore = old })
	installXrayCore = func(_ context.Context, o xraycore.Options) (string, error) {
		big := &xraycore.FlashTightError{Dir: "/opt/sbin", Free: 7 << 20, Need: 13 << 20, TooBig: true}
		if o.Flavor != "" {
			o.Smaller = nil
		}
		for {
			if slices.Contains(fits, o.Flavor) {
				*installed = o.Flavor
				return "vendored", nil
			}
			if len(o.Smaller) == 0 {
				return "", big
			}
			o.Flavor, o.Smaller = o.Smaller[0], o.Smaller[1:]
			o.Instead(o.Flavor, big)
		}
	}
	return installed
}

func TestCmdEnsureXrayCore_TakesTheBiggestThatFits(t *testing.T) {
	for _, tc := range []struct {
		name, network string
		args          []string
		fits          []string
		want          string // "" when nothing is installed
		says          []string
	}{
		{"nobody named one", "tcp", nil, []string{"superlite"}, "superlite",
			[]string{"полное ядро не поместится", "вместо него — облегчённое", "вместо него — супер-лёгкое", xraycore.DefaultTag + ", superlite)"}},
		{"superlite cannot serve", "ws", nil, []string{"lite", "superlite"}, "lite", []string{xraycore.DefaultTag + ", lite)"}},
		{"named", "tcp", []string{"--flavor=full"}, []string{"lite", "superlite"}, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, load := coreChoiceEnv(t, withActive(tc.network), "")
			installed := stubFlash(t, tc.fits...)
			var err error
			out := captureStdout(t, func() { _, err = ensureXrayCore(tc.args) })
			if (err == nil) != (tc.want != "") || *installed != tc.want {
				t.Errorf("installed %q, err = %v, want %q", *installed, err, tc.want)
			}
			for _, want := range tc.says {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
			// What is taken for want of room is not a choice, and one that cannot be
			// had is not worth another try.
			if got := load().XrayCoreFlavor; got != "" {
				t.Errorf("stored flavor %q", got)
			}
		})
	}
}
