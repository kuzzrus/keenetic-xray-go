package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// coreAnswer is what the stub of installCore says to one request.
type coreAnswer struct{ refused, err error }

// stubInstallCore replaces installCore for the test. It answers the given things
// in turn, "all is well" after that, and records the arguments it was called with.
func stubInstallCore(t *testing.T, answers ...coreAnswer) *[]string {
	t.Helper()
	asked := &[]string{}
	useInstallCore(t, func(_ *config.Config, args []string) (refused, err error) {
		*asked = append(*asked, strings.Join(args, " "))
		if len(answers) == 0 {
			return nil, nil
		}
		a := answers[0]
		answers = answers[1:]
		return a.refused, a.err
	})
	return asked
}

func useInstallCore(t *testing.T, f func(*config.Config, []string) (refused, err error)) {
	t.Helper()
	old := installCore
	t.Cleanup(func() { installCore = old })
	installCore = f
}

// installedCore puts a core with this build marker where the CLI looks for it.
func installedCore(t *testing.T, version, build string) {
	t.Helper()
	needsScripts(t)
	if err := os.WriteFile(os.Getenv("KEENETIC_XRAY_BINARY"), []byte(fakeCore(version, build, true)), 0o755); err != nil {
		t.Fatal(err)
	}
}

// wizardEnv is coreChoiceEnv for the wizard: nothing was chosen by install.sh.
func wizardEnv(t *testing.T, cfg *config.Config, base string) (load func() *config.Config) {
	t.Helper()
	_, load = coreChoiceEnv(t, cfg, base)
	for _, name := range installerCoreEnv {
		t.Setenv(name, "")
	}
	return load
}

func askCore(t *testing.T, cfg *config.Config, input string) (out string) {
	t.Helper()
	return captureStdout(t, func() { promptXrayCore(bufio.NewReader(strings.NewReader(input)), cfg) })
}

func TestPromptXrayCore_WhatIsAskedFor(t *testing.T) {
	newTag := func(c *config.Config) { c.XrayCoreTag = xraycore.PreviousTag }
	for _, tc := range []struct {
		name, network string
		set           func(*config.Config)
		installed     string // build marker of a core that is in place
		input         string
		asked         string // the arguments of the one install
		says          []string
	}{
		{"a fresh router, Enter", "tcp", nil, "", "\n", "", []string{"сейчас: не установлено", "[Enter — 1]"}},
		{"nobody there to answer", "tcp", nil, "", "", "", nil},
		{"the full one by its number", "tcp", nil, "", "1\n", "", nil},
		{"lite", "tcp", nil, "", "2\n", "--flavor=lite", nil},
		{"superlite", "xhttp", nil, "", "3\n", "--flavor=superlite", nil},
		{"the previous version", "tcp", nil, "", "4\n", "--tag=" + xraycore.PreviousTag, nil},
		{"superlite that cannot serve", "grpc", nil, "", "3\n2\n", "--flavor=lite", []string{"супер-лёгкое — не подойдёт", "gRPC", "«home»"}},
		{"what is not on the list", "tcp", nil, "", "0\n9\nполное\n4\n", "--tag=" + xraycore.PreviousTag, []string{"нет такого пункта"}},

		{"Enter keeps the previous version", "tcp", newTag, "", "\n", "", []string{"[Enter — 4]"}},
		{"back to the default from it", "tcp", newTag, "", "1\n", "--flavor=full --tag=stable", nil},
		{"another pin is kept", "tcp", func(c *config.Config) { c.XrayCoreTag = "v26.10.31" }, "", "\n", "", []string{"[Enter — оставить v26.10.31]"}},
		{"the previous version of a small core", "tcp", func(c *config.Config) { c.XrayCoreFlavor = "lite" }, "", "4\n", "--tag=" + xraycore.PreviousTag, []string{"[Enter — 2]"}},
		{"from lite to full", "tcp", func(c *config.Config) { c.XrayCoreFlavor = "lite" }, "", "1\n", "--flavor=full", nil},
		{"superlite is kept", "tcp", func(c *config.Config) { c.XrayCoreFlavor = "superlite" }, "", "\n", "", []string{"[Enter — 3]"}},
		{"superlite that no longer can", "ws", func(c *config.Config) { c.XrayCoreFlavor = "superlite" }, "", "\n", "", []string{"[Enter — 2]", "WebSocket"}},

		{"a small core nobody chose stays", "tcp", nil, "lite-676eaf6", "\n", "", []string{"сейчас: Xray 26.12.22 (облегчённое)", "[Enter — 2]"}},
		{"and is replaced when asked", "tcp", nil, "lite-676eaf6", "1\n", "--flavor=full", nil},
		{"a full core in place", "tcp", nil, "676eaf6", "1\n", "", []string{"Xray 26.12.22", "[Enter — 1]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := withActive(tc.network)
			if tc.set != nil {
				tc.set(cfg)
			}
			wizardEnv(t, cfg, "")
			if tc.installed != "" {
				installedCore(t, "26.12.22", tc.installed)
			}
			asked := stubInstallCore(t)
			out := askCore(t, cfg, tc.input)
			if want := []string{tc.asked}; !slices.Equal(*asked, want) {
				t.Errorf("installs = %q, want %q\n%s", *asked, want, out)
			}
			for _, want := range tc.says {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

// A core that did not work out, whichever way, is not the end of the wizard: it
// says why and lets the operator take another or go on without.
func TestPromptXrayCore_AsksAgainAfterTrouble(t *testing.T) {
	offline := coreAnswer{err: errors.New("no route to host")}
	refused := coreAnswer{refused: errors.New(`profile "home": no such feature`)}
	for _, tc := range []struct {
		name    string
		answers []coreAnswer
		input   string
		asked   []string
		says    []string
	}{
		{"offline, go on without", []coreAnswer{offline}, "\n\n", []string{""}, []string{"no route to host"}},
		{"offline, nobody there", []coreAnswer{offline}, "", []string{""}, nil},
		{"offline, once more", []coreAnswer{offline}, "\n1\n", []string{"", ""}, nil},
		{"the core refuses the config, the previous one", []coreAnswer{refused}, "\n4\n", []string{"", "--tag=" + xraycore.PreviousTag},
			[]string{"no such feature", "не поднимется", "Попробуй другое"}},
		{"both do", []coreAnswer{refused, refused}, "\n4\n\n", []string{"", "--tag=" + xraycore.PreviousTag}, []string{"дело в самой ссылке"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := withActive("tcp")
			wizardEnv(t, cfg, "")
			asked := stubInstallCore(t, tc.answers...)
			out := askCore(t, cfg, tc.input)
			if !slices.Equal(*asked, tc.asked) {
				t.Errorf("installs = %q, want %q\n%s", *asked, tc.asked, out)
			}
			for _, want := range tc.says {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

// What install.sh was told is the answer. Only a core that did not work out makes
// it a question, and then its flags are out of the way.
func TestPromptXrayCore_InstallerFlagsAreTheAnswer(t *testing.T) {
	for _, name := range installerCoreEnv {
		t.Run(name, func(t *testing.T) {
			cfg := withActive("tcp")
			wizardEnv(t, cfg, "")
			t.Setenv(name, "lite") // the value is ensureXrayCore's business
			asked := stubInstallCore(t)
			out := askCore(t, cfg, "4\n")
			if want := []string{""}; !slices.Equal(*asked, want) {
				t.Errorf("installs = %q, want %q", *asked, want)
			}
			if strings.Contains(out, "Enter") {
				t.Errorf("asked although the installer was told:\n%s", out)
			}
			if os.Getenv(name) != "lite" {
				t.Error("the flag was dropped before it did its work")
			}

			asked = stubInstallCore(t, coreAnswer{err: errors.New("offline")})
			askCore(t, cfg, "4\n")
			if want := []string{"", "--tag=" + xraycore.PreviousTag}; !slices.Equal(*asked, want) {
				t.Errorf("after trouble: installs = %q, want %q", *asked, want)
			}
			if v, there := os.LookupEnv(name); there {
				t.Errorf("%s=%q still overrules the menu", name, v)
			}
		})
	}
}

// The wizard saves the config again after the core step, so it has to pick up the
// choice that the install put into the file.
func TestRunSetupInteractive_TheCoreChoiceSurvivesTheWizard(t *testing.T) {
	needsScripts(t)
	core := fakeCore(strings.TrimPrefix(xraycore.DefaultTag, "v"), "superlite-676eaf6.2", true)
	load := wizardEnv(t, config.Default(), fakeRelease(t, xraycore.DefaultTag, core))
	useInstallCore(t, realInstallCore)
	out := captureStdout(t, func() {
		if err := runSetup(strings.NewReader(testVLESSURI+"\n\n\n\n3\n"), setupOpts{}); err != nil {
			t.Error(err)
		}
	})
	got := load()
	if got.XrayCoreFlavor != xraycore.FlavorSuperlite || len(got.Profiles) != 1 {
		t.Errorf("flavor %q and %d profiles saved\n%s", got.XrayCoreFlavor, len(got.Profiles), out)
	}
	if data, err := os.ReadFile(os.Getenv("KEENETIC_XRAY_BINARY")); err != nil || string(data) != core {
		t.Errorf("installed core = %q (%v)\n%s", data, err, out)
	}
	if !strings.Contains(out, "ядро:      Xray 26.12.22 (супер-лёгкое)") {
		t.Errorf("the summary does not name the core:\n%s", out)
	}
}

// The install writes its choice into the file, and that is another file than the one
// the wizard read: what the wizard is told after the core step has to be saved all
// the same, and not only what the install wrote.
func TestPromptXrayCore_TheWizardCanSaveAfterIt(t *testing.T) {
	needsScripts(t)
	core := fakeCore(strings.TrimPrefix(xraycore.DefaultTag, "v"), "superlite-676eaf6.2", true)
	load := wizardEnv(t, config.Default(), fakeRelease(t, xraycore.DefaultTag, core))
	useInstallCore(t, realInstallCore)
	cfg, err := config.Load(configPath()) // as runSetup does
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Proxy0.Enabled {
		t.Fatal("Proxy0 is off before the wizard: the test would see nothing")
	}

	out := askCore(t, cfg, "3\n") // superlite: the install saves the choice itself
	if got := load().XrayCoreFlavor; got != xraycore.FlavorSuperlite {
		t.Fatalf("flavor %q in the file, want superlite: the core step did not change the file, so the test says nothing\n%s", got, out)
	}

	cfg.Proxy0.Enabled = false // what the transport step does next
	if err := cfg.Save(configPath()); err != nil {
		t.Fatalf("the wizard cannot save what it is told after the core step: %v", err)
	}
	if got := load(); got.Proxy0.Enabled || got.XrayCoreFlavor != xraycore.FlavorSuperlite {
		t.Errorf("saved: Proxy0 on = %v, flavor %q; want it off and superlite", got.Proxy0.Enabled, got.XrayCoreFlavor)
	}
}

// On a flash that may be too small for the full core, Enter is not "1": it leaves
// the size to ensureXrayCore, and only a number names a build.
func TestPromptXrayCore_ATightFlash(t *testing.T) {
	const enterFits = "[Enter — самое большое из тех, что поместятся]"
	old := flashRoom
	t.Cleanup(func() { flashRoom = old })
	for _, tc := range []struct {
		name      string
		free      int64
		flavor    string
		installed string
		input     string
		asked     string
		prompt    string
	}{
		{"Enter", 7 << 20, "", "", "\n", "", enterFits},
		{"full by its number", 7 << 20, "", "", "1\n", "--flavor=full", enterFits},
		{"superlite", 7 << 20, "", "", "3\n", "--flavor=superlite", enterFits},
		{"one was chosen", 7 << 20, "lite", "", "\n", "", "[Enter — 2]"},
		{"one is there", 7 << 20, "", "superlite-676eaf6.2", "\n", "", "[Enter — 3]"},
		{"plenty of room", tightFlash, "", "", "\n", "", "[Enter — 1]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flashRoom = func() (int64, error) { return tc.free, nil }
			cfg := withActive("tcp")
			cfg.XrayCoreFlavor = tc.flavor
			wizardEnv(t, cfg, "")
			if tc.installed != "" {
				installedCore(t, "26.12.22", tc.installed)
			}
			asked := stubInstallCore(t)
			out := askCore(t, cfg, tc.input)
			if want := []string{tc.asked}; !slices.Equal(*asked, want) {
				t.Errorf("installs = %q, want %q", *asked, want)
			}
			if !strings.Contains(out, tc.prompt) || strings.Contains(out, "свободно всего 7 МБ") != (tc.free < tightFlash) {
				t.Errorf("want the prompt %q and the free space when it is short:\n%s", tc.prompt, out)
			}
		})
	}
}

func TestPromptXrayCore_ACoreThatDoesNotFitIsSaidSo(t *testing.T) {
	cfg := withActive("tcp")
	wizardEnv(t, cfg, "")
	big := &xraycore.FlashTightError{Dir: "/opt/sbin", Free: 7 << 20, Need: 13 << 20, TooBig: true}
	asked := stubInstallCore(t, coreAnswer{err: fmt.Errorf("ensuring xray-core: %w", big)})
	out := askCore(t, cfg, "1\n3\n")
	if want := []string{"", "--flavor=superlite"}; !slices.Equal(*asked, want) {
		t.Errorf("installs = %q, want %q", *asked, want)
	}
	if !strings.Contains(out, "не вышло: это ядро сюда не поместится: с запасом нужно 13.0 МБ") {
		t.Errorf("the reason is not in plain words:\n%s", out)
	}
}
