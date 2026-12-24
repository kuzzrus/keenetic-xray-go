package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/install"
)

func TestCmdInternal_PostinstSetupThenPrermCleanup(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_PRODUCTION_CONFIG", filepath.Join(dir, "lib", "xray-production.json"))
	t.Setenv("KEENETIC_XRAY_LOG_DIR", filepath.Join(dir, "log"))
	t.Setenv("KEENETIC_XRAY_RUN_DIR", filepath.Join(dir, "run"))
	t.Setenv("KEENETIC_XRAY_OPT", dir)
	t.Setenv("KEENETIC_XRAY_CRON_FILE", filepath.Join(dir, "cron", "root"))

	if err := run([]string{"internal", "postinst-setup"}); err != nil {
		t.Fatalf("postinst-setup: %v", err)
	}

	cfg, err := config.Load(configFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Variant != config.VariantFull {
		t.Errorf("Variant = %q, want %q (plenty of space in a tmpdir)", cfg.Variant, config.VariantFull)
	}
	if _, err := os.Stat(filepath.Dir(configFile)); err != nil {
		t.Errorf("config dir should exist: %v", err)
	}
	if enabled, err := install.WatchdogEnabled(cronFilePath()); err != nil || !enabled {
		t.Errorf("watchdog should be enabled after postinst-setup: enabled=%v err=%v", enabled, err)
	}

	// A second postinst-setup run (upgrade case) must not touch an
	// already-configured config.json.
	cfg.Profiles = []config.Profile{{
		UUID: "u", Address: "a", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "keep-me",
	}}
	cfg.PrimaryIndex = 0
	if err := cfg.Save(configFile); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"internal", "postinst-setup"}); err != nil {
		t.Fatalf("second postinst-setup: %v", err)
	}
	got, err := config.Load(configFile)
	if err != nil {
		t.Fatalf("Load after second postinst-setup: %v", err)
	}
	if len(got.Profiles) != 1 || got.Profiles[0].Remark != "keep-me" {
		t.Errorf("upgrade should not touch existing config: %#v", got.Profiles)
	}

	// Proxy0 is on by default in a fresh config...
	fresh := filepath.Join(t.TempDir(), "fresh.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", fresh)
	if err := run([]string{"internal", "postinst-setup"}); err != nil {
		t.Fatalf("postinst-setup (fresh): %v", err)
	}
	if c, _ := config.Load(fresh); !c.Proxy0.Enabled {
		t.Error("fresh config: Proxy0.Enabled should default to true")
	}
	// ...unless install.sh passed --no-proxy0.
	noP := filepath.Join(t.TempDir(), "noproxy.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", noP)
	t.Setenv("KEENETIC_XRAY_NO_PROXY0", "1")
	if err := run([]string{"internal", "postinst-setup"}); err != nil {
		t.Fatalf("postinst-setup (--no-proxy0): %v", err)
	}
	if c, _ := config.Load(noP); c.Proxy0.Enabled {
		t.Error("KEENETIC_XRAY_NO_PROXY0 should turn Proxy0 off")
	}
	t.Setenv("KEENETIC_XRAY_NO_PROXY0", "")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)

	// prerm-cleanup without --purge leaves everything alone -- except the
	// watchdog cron entry (INST-05), which comes off unconditionally: a
	// plain `opkg remove` used to leave it firing forever at a
	// now-deleted binary, and it's harmless to clear even on an upgrade
	// since postinst-setup above already proved it force-installs the
	// entry regardless of prior state.
	if err := run([]string{"internal", "prerm-cleanup"}); err != nil {
		t.Fatalf("prerm-cleanup: %v", err)
	}
	if _, err := os.Stat(configFile); err != nil {
		t.Errorf("config.json should survive a non-purge prerm-cleanup: %v", err)
	}
	if enabled, err := install.WatchdogEnabled(cronFilePath()); err != nil || enabled {
		t.Errorf("watchdog should be disabled after prerm-cleanup (even non-purge): enabled=%v err=%v", enabled, err)
	}

	// prerm-cleanup --purge removes it.
	if err := run([]string{"internal", "prerm-cleanup", "--purge"}); err != nil {
		t.Fatalf("prerm-cleanup --purge: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(configFile)); !os.IsNotExist(err) {
		t.Errorf("config dir should be removed after --purge, stat err = %v", err)
	}
}

// TestCmdNeedsSetup is INST-01's regression test: config.json existing
// at all used to be postinst's own signal for "already configured,
// skip the wizard" -- but postinst-setup (run moments earlier in the
// same postinst invocation) unconditionally creates an empty-profiles
// skeleton file if none exists yet, so that signal was always true by
// the time it was checked, even on a genuinely fresh install. The real
// signal is whether any profiles are actually configured.
func TestCmdNeedsSetup(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)

	// The exact bug shape: a fresh skeleton config exists (file present)
	// but has no profiles -- setup must still be reported as needed.
	if err := config.Default().Save(configFile); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"internal", "needs-setup"})
	if err != nil {
		t.Errorf("needs-setup on a profile-less config: got error %v, want nil (exit 0, needs setup)", err)
	}

	// A real, configured profile -- setup is not needed.
	cfg, _ := config.Load(configFile)
	cfg.Profiles = []config.Profile{{
		UUID: "u", Address: "a", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "configured",
	}}
	if err := cfg.Save(configFile); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"internal", "needs-setup"})
	var code silentExitCode
	if !errors.As(err, &code) || code != 1 {
		t.Errorf("needs-setup on a configured profile: got %v (%T), want silentExitCode(1)", err, err)
	}
}

func TestNdmHookPaths_DerivesSiblings(t *testing.T) {
	t.Setenv("KEENETIC_XRAY_NETFILTER_HOOK", "/x/ndm/netfilter.d/50-keenetic-xray.sh")
	got := ndmHookPaths()
	// The daemon only ever runs on Linux; normalise separators so the
	// derivation is still checkable from the Windows dev box.
	want := []string{
		"/x/ndm/netfilter.d/50-keenetic-xray.sh",
		"/x/ndm/ifipchanged.d/50-keenetic-xray.sh",
		"/x/ndm/ifstatechanged.d/50-keenetic-xray.sh",
	}
	if len(got) != len(want) {
		t.Fatalf("ndmHookPaths() = %v, want %v", got, want)
	}
	for i := range want {
		if filepath.ToSlash(got[i]) != want[i] {
			t.Errorf("ndmHookPaths()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// prerm-cleanup drops every ndm hook, not just netfilter.d, so a botched
// removal can't leave one behind SIGUSR1'ing a dead PID.
func TestCmdInternal_PrermCleanupRemovesAllNdmHooks(t *testing.T) {
	dir := t.TempDir()
	nf := filepath.Join(dir, "ndm", "netfilter.d", "50-keenetic-xray.sh")
	t.Setenv("KEENETIC_XRAY_NETFILTER_HOOK", nf)
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(dir, "etc", "config.json"))
	// prerm-cleanup also drops the watchdog's cron entry; without these it
	// wrote the real /opt/var/spool/cron/crontabs/root whenever the suite
	// ran as root (2026-09-27 external review, N3 -- and it did, on a dev
	// box).
	t.Setenv("KEENETIC_XRAY_CRON_FILE", filepath.Join(dir, "cron", "root"))
	t.Setenv("KEENETIC_XRAY_WATCHDOG_SCRIPT", filepath.Join(dir, "watchdog.sh"))
	t.Setenv("KEENETIC_XRAY_WATCHDOG_LOG", filepath.Join(dir, "watchdog.log"))

	hooks := ndmHookPaths()
	for _, h := range hooks {
		if err := os.MkdirAll(filepath.Dir(h), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := run([]string{"internal", "prerm-cleanup"}); err != nil {
		t.Fatalf("prerm-cleanup: %v", err)
	}
	for _, h := range hooks {
		if _, err := os.Stat(h); !os.IsNotExist(err) {
			t.Errorf("hook %s should be gone after prerm-cleanup, stat err = %v", h, err)
		}
	}
}

func TestCmdEnsureXrayCore_TagPersistsBeforeDownload(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_BINARY", filepath.Join(dir, "xray"))
	t.Setenv("KEENETIC_XRAY_CORE", "vendored")
	// Point the download at a dead local address so the fetch fails
	// instantly -- we only care that the tag is validated and saved first.
	t.Setenv("KEENETIC_XRAY_CORE_BASE_URL", "http://127.0.0.1:0")

	// An explicit --tag is recorded to config even though the fetch that
	// follows can't succeed in a test.
	_ = run([]string{"internal", "ensure-xray-core", "--tag=v26.9.8"})
	if cfg, err := config.Load(configFile); err != nil || cfg.XrayCoreTag != "v26.9.8" {
		t.Fatalf("XrayCoreTag = %q (err %v), want v26.9.8 persisted", cfg.XrayCoreTag, err)
	}

	// "stable" clears it again.
	_ = run([]string{"internal", "ensure-xray-core", "--tag=stable"})
	if cfg, _ := config.Load(configFile); cfg.XrayCoreTag != "" {
		t.Errorf("XrayCoreTag = %q, want cleared by --tag=stable", cfg.XrayCoreTag)
	}

	// A malformed tag is rejected and nothing is written -- and the message
	// shows a real example tag even when no prerelease is on offer.
	err := run([]string{"internal", "ensure-xray-core", "--tag=nightly"})
	if err == nil {
		t.Fatal("expected an error for --tag=nightly")
	}
	if !strings.Contains(err.Error(), "like v") {
		t.Errorf("error = %q, want it to name an example tag (like vX.Y.Z)", err)
	}
}

func TestCmdEnsureXrayCore_FlavorIsValidatedPersistedAndCleared(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_BINARY", filepath.Join(dir, "xray"))
	t.Setenv("KEENETIC_XRAY_CORE", "vendored")
	t.Setenv("KEENETIC_XRAY_CORE_BASE_URL", "http://127.0.0.1:0") // the fetch fails at once; only the bookkeeping is under test

	flavor := func() string {
		t.Helper()
		cfg, err := config.Load(configFile)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.XrayCoreFlavor
	}

	// recorded even though the fetch that follows cannot succeed, like --tag
	_ = run([]string{"internal", "ensure-xray-core", "--flavor=lite"})
	if got := flavor(); got != "lite" {
		t.Fatalf("XrayCoreFlavor = %q, want lite persisted", got)
	}

	// "auto" clears the preference again
	_ = run([]string{"internal", "ensure-xray-core", "--flavor=auto"})
	if got := flavor(); got != "" {
		t.Errorf("XrayCoreFlavor = %q, want cleared by --flavor=auto", got)
	}

	// junk is rejected and nothing is written
	_ = run([]string{"internal", "ensure-xray-core", "--flavor=superlite"})
	err := run([]string{"internal", "ensure-xray-core", "--flavor=mini"})
	if err == nil || !strings.Contains(err.Error(), "--flavor") || !strings.Contains(err.Error(), "superlite") {
		t.Errorf("--flavor=mini: err = %v, want one naming the flag and what it takes", err)
	}
	if got := flavor(); got != "superlite" {
		t.Errorf("XrayCoreFlavor = %q, want the rejected value to leave superlite alone", got)
	}
}

func TestCmdEnsureXrayCore_FlavorFromTheInstallEnvironment(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_BINARY", filepath.Join(dir, "xray"))
	t.Setenv("KEENETIC_XRAY_CORE", "vendored")
	t.Setenv("KEENETIC_XRAY_CORE_BASE_URL", "http://127.0.0.1:0")
	t.Setenv("KEENETIC_XRAY_CORE_FLAVOR", "lite") // what install.sh --lite exports

	_ = run([]string{"internal", "ensure-xray-core"})
	if cfg, err := config.Load(configFile); err != nil || cfg.XrayCoreFlavor != "lite" {
		t.Errorf("XrayCoreFlavor = %q (err %v), want lite from the environment", cfg.XrayCoreFlavor, err)
	}
}

func TestCmdEnsureXrayCore_ASmallCoreCannotBeCombinedWithEntware(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_BINARY", filepath.Join(dir, "xray"))
	t.Setenv("KEENETIC_XRAY_CORE_BASE_URL", "http://127.0.0.1:0")

	for _, flavor := range []string{"lite", "superlite"} {
		err := run([]string{"internal", "ensure-xray-core", "--prefer=entware", "--flavor=" + flavor})
		if err == nil || !strings.Contains(err.Error(), "entware") || !strings.Contains(err.Error(), "--flavor "+flavor) {
			t.Fatalf("err = %v, want the %s/entware conflict named", err, flavor)
		}
		if _, statErr := os.Stat(configFile); statErr == nil {
			if cfg, _ := config.Load(configFile); cfg.XrayCoreFlavor != "" {
				t.Errorf("XrayCoreFlavor = %q: a refused combination must not be recorded", cfg.XrayCoreFlavor)
			}
		}
	}
}

func TestCmdEnsureXrayCore_ABadTagLeavesTheFlavorUnrecorded(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_BINARY", filepath.Join(dir, "xray"))
	t.Setenv("KEENETIC_XRAY_CORE", "vendored")
	t.Setenv("KEENETIC_XRAY_CORE_BASE_URL", "http://127.0.0.1:0")

	if err := run([]string{"internal", "ensure-xray-core", "--tag=nightly", "--flavor=lite"}); err == nil {
		t.Fatal("expected an error for --tag=nightly")
	}
	if _, statErr := os.Stat(configFile); statErr == nil {
		if cfg, _ := config.Load(configFile); cfg.XrayCoreFlavor != "" {
			t.Errorf("XrayCoreFlavor = %q: nothing may be saved when another argument is bad", cfg.XrayCoreFlavor)
		}
	}

	// both valid: both recorded by the one save
	_ = run([]string{"internal", "ensure-xray-core", "--tag=v26.9.8", "--flavor=lite"})
	cfg, err := config.Load(configFile)
	if err != nil || cfg.XrayCoreTag != "v26.9.8" || cfg.XrayCoreFlavor != "lite" {
		t.Errorf("config = tag %q flavor %q (err %v), want v26.9.8 and lite", cfg.XrayCoreTag, cfg.XrayCoreFlavor, err)
	}
}

func TestCmdEnsureXrayCore_AStoredLiteDoesNotBlockAnEntwareRepair(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "etc", "keenetic-xray", "config.json")
	t.Setenv("KEENETIC_XRAY_CONFIG", configFile)
	t.Setenv("KEENETIC_XRAY_BINARY", filepath.Join(dir, "xray"))
	t.Setenv("KEENETIC_XRAY_CORE_BASE_URL", "http://127.0.0.1:0")
	cfg := config.Default()
	cfg.XrayCoreFlavor = "lite"
	if err := cfg.Save(configFile); err != nil {
		t.Fatal(err)
	}

	err := run([]string{"internal", "ensure-xray-core", "--prefer=entware"})
	if err != nil && strings.Contains(err.Error(), "--flavor lite needs") {
		t.Errorf("err = %v: a stored flavor must not turn into a conflict (only an explicit --flavor=lite does)", err)
	}
}
