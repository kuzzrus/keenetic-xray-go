package botcontrol

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

func tightHandler(t *testing.T, tight *xraycore.FlashTightError, swap *[]string) (*RouterHandler, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "c.json")
	return &RouterHandler{
		Config:       config.Default(),
		ConfigPath:   cfgPath,
		XrayBinary:   filepath.Join(dir, "xray"),
		InitScript:   "/opt/etc/init.d/S99keenetic-xray",
		ensureCoreFn: func(context.Context, xraycore.Options) (string, error) { return "", tight },
		swapCoreFn: func(script string) error {
			*swap = append(*swap, script)
			return nil
		},
	}, cfgPath
}

func TestUpdateCore_ARunningCoreOnTightFlashIsSwappedWithTheDaemonStopped(t *testing.T) {
	var scripts []string
	h, cfgPath := tightHandler(t, &xraycore.FlashTightError{Dir: "/opt/sbin", Free: 3 << 20, Need: 10 << 20, InUse: true}, &scripts)

	out, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"lite"}})
	if err != nil {
		t.Fatalf("update_core lite: %v", err)
	}
	if len(scripts) != 1 {
		t.Fatalf("detached swaps started = %d, want 1", len(scripts))
	}
	s := scripts[0]
	for _, want := range []string{"S99keenetic-xray' stop", "internal ensure-xray-core --prefer=vendored --force --flavor=lite", "S99keenetic-xray' start", coreSwapLog} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "--tag=") {
		t.Errorf("no tag was named, so none may be passed:\n%s", s)
	}
	if !strings.Contains(out, "мало флеш-памяти") || !strings.Contains(out, coreSwapLog) {
		t.Errorf("out = %q, want the reason and where the log is", out)
	}
	if _, statErr := os.Stat(cfgPath); statErr == nil {
		t.Error("the handler must not save the choice itself: the CLI in the script does, once the core is really replaced")
	}
}

func TestUpdateCore_TightSwapPassesTheTagAndStable(t *testing.T) {
	var scripts []string
	h, _ := tightHandler(t, &xraycore.FlashTightError{InUse: true}, &scripts)
	h.Config.XrayCoreTag = "v26.9.8"
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"v26.10.31"}, []string{"ensure-xray-core --prefer=vendored --force --tag=v26.10.31;"}},
		{[]string{"stable"}, []string{"--tag=stable"}},
		{[]string{"auto"}, []string{"--flavor=auto"}},
	} {
		scripts = nil
		if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: tc.args}); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		for _, w := range tc.want {
			if len(scripts) != 1 || !strings.Contains(scripts[0], w) {
				t.Errorf("%v: script %v lacks %q", tc.args, scripts, w)
			}
		}
	}
}

func TestUpdateCore_NoRoomEvenInRAMIsReportedWithoutSwapping(t *testing.T) {
	var scripts []string
	h, _ := tightHandler(t, &xraycore.FlashTightError{Dir: "/opt/sbin", Free: 3 << 20, Need: 10 << 20, RAMFree: 1 << 20, RAMFull: true}, &scripts)
	_, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"lite"}})
	if err == nil || !strings.Contains(err.Error(), "негде") {
		t.Fatalf("err = %v, want the no-room explanation", err)
	}
	if len(scripts) != 0 {
		t.Error("nothing may be stopped when the swap cannot work")
	}
}

func TestUpdateCore_TightSwapNeedsAnInitScript(t *testing.T) {
	var scripts []string
	h, _ := tightHandler(t, &xraycore.FlashTightError{InUse: true}, &scripts)
	h.InitScript = ""
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"lite"}}); err == nil {
		t.Fatal("expected an error without an init script")
	}
	if len(scripts) != 0 {
		t.Error("nothing may run without an init script")
	}
}

func TestCoreSwapScript(t *testing.T) {
	got := coreSwapScript("/opt/etc/init.d/S99keenetic-xray", "/opt/sbin/keenetic-xray", "", "lite", true, true)
	want := "( sleep 3; '/opt/etc/init.d/S99keenetic-xray' stop; sleep 2; '/opt/sbin/keenetic-xray' internal ensure-xray-core --prefer=vendored --force --flavor=lite --tag=stable; '/opt/etc/init.d/S99keenetic-xray' start ) >" + coreSwapLog + " 2>&1"
	if got != want {
		t.Errorf("script =\n%s\nwant\n%s", got, want)
	}
	// the daemon is started again even when the swap failed
	if !strings.Contains(got, "--flavor=lite --tag=stable;") {
		t.Error("the steps must be separated by ';', not '&&'")
	}
	// nothing named, no tag or flavor passed: the CLI goes by what is stored. It is
	// still told to replace the core that runs, or a "reinstall" would do nothing.
	if got := coreSwapScript("/init", "/bin/kx", "v26.11.9", "superlite", false, false); !strings.Contains(got, "'/bin/kx' internal ensure-xray-core --prefer=vendored --force; '/init' start") {
		t.Errorf("script passes what the command did not name, or does not ask for the core to be replaced:\n%s", got)
	}
}

func TestShQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/sbin/x": `'/opt/sbin/x'`,
		"it's":        `'it'\''s'`,
		"with space":  `'with space'`,
		"":            `''`,
		"$(rm -rf /)": `'$(rm -rf /)'`,
	} {
		if got := shQuote(in); got != want {
			t.Errorf("shQuote(%q) = %s, want %s", in, got, want)
		}
	}
}
