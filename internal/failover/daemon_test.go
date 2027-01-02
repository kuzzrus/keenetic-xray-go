package failover

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// naiveProfile is a minimal valid naive profile for the sidecar-lifecycle
// tests below. The FAILOVER_TEST_HELPER fake process (see TestMain) never
// inspects argv, so it stands in for the `naive` binary exactly as it
// already does for xray-core -- no real naive binary needed in CI.
func naiveProfile(remark string) config.Profile {
	return config.Profile{
		Protocol: "naive",
		Remark:   remark,
		Address:  "naive.invalid",
		Port:     8443,
		User:     "alice",
		Password: "s3cret",
	}
}

// helperPaths and naiveConfig are what the FAILOVER_TEST_HELPER=daemon of TestMain
// runs on. Its xray and naive have names of their own, so that a test can count
// them.
func helperPaths(dir string) Paths {
	return Paths{
		XrayBinary:       filepath.Join(dir, "xray"),
		NaiveBinary:      filepath.Join(dir, "naive"),
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		SweepConfig:      filepath.Join(dir, "sweep.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
}

func naiveConfig() *config.Config {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{naiveProfile("solo")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 0
	return cfg
}

// waitUntil polls cond until it's true or timeout elapses. Supervisor.Start
// (internal/xrayctl) returns as soon as its supervising goroutine is
// launched, before that goroutine has necessarily reached the point of
// recording the child process -- so Running() can still read false for a
// moment right after Start() returns. Same pattern as xrayctl's own test
// helper of the same name (a plain immediate check flaked under CI's
// -race, which slows and reorders goroutine scheduling enough to make
// that window land).
func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", timeout)
}

// TestMain lets `go test` re-exec the test binary itself as a stand-in
// for the xray binary Daemon supervises via xrayctl.Supervisor -- avoids
// needing a real xray-core binary in CI. Mirrors the pattern in
// internal/xrayctl's own tests. The fake doesn't need to act as a real
// proxy for the tests here: ForceSwitch/State bypass health-check probing
// entirely, and the concurrency property under test doesn't depend on
// probes succeeding.
func TestMain(m *testing.M) {
	switch os.Getenv("FAILOVER_TEST_HELPER") {
	case "1":
		time.Sleep(time.Hour)
		return
	case "daemon": // a whole daemon, for a test to kill
		_ = NewDaemon(helperPaths(os.Getenv("FAILOVER_TEST_DIR")), naiveConfig()).Run(context.Background())
		return
	case "crash-on-tun":
		// An xray-core that cannot bring up the TUN inbound: exits at
		// once if its config (`run -c <path>`) has one, runs like any
		// other fake otherwise.
		for i, a := range os.Args {
			if a == "-c" && i+1 < len(os.Args) {
				if data, err := os.ReadFile(os.Args[i+1]); err == nil && strings.Contains(string(data), `"protocol": "tun"`) {
					os.Exit(1)
				}
			}
		}
		time.Sleep(time.Hour)
		return
	}
	os.Exit(m.Run())
}

// TestDaemon_Run_IdlesWithoutProfiles covers the fresh-install case: no
// primary/backup configured yet, which is always true the first time
// postinst starts the daemon via init.d, before the user has run
// `keenetic-xray setup`. Run must not error out here -- an immediate
// error made the daemon process exit almost instantly, which made
// init.d's post-start "is it still running" check report failure and
// the whole opkg installation register as failed (confirmed on real
// hardware). It must instead idle until ctx is cancelled.
//
// FAIL-01: while idling here, Run must still service do()-routed
// commands (Snapshot/ForceSwitch/ReloadConfig) -- the old code's bare
// <-ctx.Done() didn't read d.commands at all, so any such call hung
// until the caller's own timeout instead of returning promptly.
func TestDaemon_Run_IdlesWithoutProfiles(t *testing.T) {
	d := NewDaemon(Paths{}, config.Default()) // no profiles at all

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	// Run must still be idling, not already returned, a short moment
	// after starting -- this is what actually caught the bug: the old
	// code returned an error near-instantly here.
	select {
	case err := <-runErr:
		t.Fatalf("Run returned early (%v) instead of idling without a primary configured", err)
	case <-time.After(100 * time.Millisecond):
	}

	snapCtx, snapCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer snapCancel()
	if _, ran := d.Snapshot(snapCtx); !ran {
		t.Error("Snapshot did not run while Run was idling without a primary -- FAIL-01 regression")
	}

	cancel()
	select {
	case err := <-runErr:
		if err != context.Canceled {
			t.Errorf("Run returned %v after cancellation, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

// Profiles come and go while the daemon runs, and it follows without a restart:
// idle with none, supervising with one, checking and ready to switch with two,
// and back again. The mode used to be chosen once, when Run started, so a backup
// added later ("applied on the fly, no restart needed") was never switched to.
func TestDaemon_Run_FollowsTheProfilesWithoutARestart(t *testing.T) {
	dir := t.TempDir()
	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	with := func(profiles int) *config.Config {
		cfg := config.Default()
		cfg.Failover.CheckIntervalSeconds = 60 // nothing is to tick while this runs
		cfg.PrimaryIndex, cfg.BackupIndex = -1, -1
		for i, name := range []string{"primary", "backup"}[:profiles] {
			cfg.Profiles = append(cfg.Profiles, config.Profile{
				UUID: name, Address: name + ".invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: name,
			})
			if i == 0 {
				cfg.PrimaryIndex = 0
			} else {
				cfg.BackupIndex = 1
			}
		}
		return cfg
	}
	d := NewDaemon(paths, with(0))

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-runErr:
		case <-time.After(20 * time.Second): // prod.Stop() on the fake xray can be slow to reap
			t.Error("Run did not return after cancel")
		}
	}()

	// Run decides on the mode before it takes the next command, so by the time
	// this one is answered the reload before it has had its effect.
	expect := func(step string, production, checks bool) {
		t.Helper()
		var started, checking bool
		if !d.do(ctx, func(context.Context) { started, checking = d.actions.started, d.ticker != nil }) {
			t.Fatalf("%s: the daemon does not answer", step)
		}
		if started != production || checking != checks {
			t.Fatalf("%s: production started = %v, health checks = %v; want %v and %v", step, started, checking, production, checks)
		}
		// The supervisor starts the process on a goroutine of its own.
		for deadline := time.Now().Add(10 * time.Second); production && !d.actions.prod.Running(); {
			if time.Now().After(deadline) {
				t.Fatalf("%s: production was started and is not running", step)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	reload := func(profiles int) {
		t.Helper()
		if !d.ReloadConfig(ctx, with(profiles)) {
			t.Fatalf("ReloadConfig with %d profiles: the daemon did not take it", profiles)
		}
	}

	expect("no profiles", false, false)
	reload(1)
	expect("a primary has come", true, false)
	reload(1)
	expect("the same primary again", true, false)
	reload(2)
	expect("a backup has come", true, true)

	ticks := func(step string, want bool) {
		t.Helper()
		var got bool
		if !d.do(ctx, func(context.Context) { got = d.ticks() }) {
			t.Fatalf("%s: the daemon does not answer", step)
		}
		if got != want {
			t.Fatalf("%s: the machine is ticked = %v, want %v", step, got, want)
		}
	}
	ticks("a backup has come", true)

	// The other way the ticker stays, and what it is for depends on where the
	// machine is. At rest on the primary there is nothing to begin an episode
	// with: `setup` without a backup leaves the other profile in the pool and
	// points the backup at the primary itself.
	noBackup := with(2)
	noBackup.BackupIndex = noBackup.PrimaryIndex
	if !d.ReloadConfig(ctx, noBackup) {
		t.Fatal("ReloadConfig with the backup pointed at the primary: the daemon did not take it")
	}
	expect("the backup is the primary itself", true, true)
	ticks("the backup is the primary itself", false)
	reload(1)
	ticks("the backup is gone", false)

	// In the middle of an episode it is the ticks that take production back.
	reload(2)
	ticks("a backup again", true)
	if err := d.ForceSwitch(ctx, RoleBackup); err != nil {
		t.Fatalf("ForceSwitch to backup: %v", err)
	}
	reload(1)
	expect("the backup is gone from under production", true, true)
	ticks("the backup is gone from under production", true)

	reload(0)
	expect("the primary is gone as well", true, true) // what runs is left running, as before
}

// A command served while the first start is being retried may start production
// itself. The next attempt used to come all the same, and put an operator's
// switch to backup back on primary.
func TestDaemon_Run_ACommandThatStartsProductionEndsTheRetries(t *testing.T) {
	origMin, origMax := startRetryMin, startRetryMax
	startRetryMin, startRetryMax = time.Second, time.Second
	t.Cleanup(func() { startRetryMin, startRetryMax = origMin, origMax })

	dir := t.TempDir()
	confDir := filepath.Join(dir, "not-there-yet")
	cfg := config.Default()
	cfg.Failover.CheckIntervalSeconds = 60 // nothing is to tick while this runs
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary"},
		{UUID: "b", Address: "backup.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup"},
	}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	d := NewDaemon(Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(confDir, "production.json"), // unwritable until confDir exists
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-runErr:
		case <-time.After(20 * time.Second):
			t.Error("Run did not return after cancel")
		}
	}()

	if _, ran := d.Snapshot(ctx); !ran { // answered from the wait after the first failed attempt
		t.Fatal("the daemon does not answer while it retries the start")
	}
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := d.ForceSwitch(ctx, RoleBackup); err != nil {
		t.Fatalf("ForceSwitch to backup: %v", err)
	}
	time.Sleep(startRetryMax + 500*time.Millisecond) // past where the next attempt would have been
	if snap, _ := d.Snapshot(ctx); snap.LiveRole != RoleBackup {
		t.Errorf("LiveRole = %v after the retry interval, want the backup the operator switched to", snap.LiveRole)
	}
}

// TestDaemon_Run_SingleProfile: a config with a primary but no distinct
// backup (BackupIndex == PrimaryIndex, the "skip backup" setup path)
// must actually start serving -- production instance up, Snapshot works,
// LiveRole primary -- and just supervise it, no failover loop.
func TestDaemon_Run_SingleProfile(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "solo"},
	}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 0 // no separate backup

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	snap, ran := d.Snapshot(ctx)
	if !ran {
		t.Fatal("Snapshot: daemon reported not running in single-profile mode")
	}
	if snap.State != StateActivePrimary || snap.LiveRole != RolePrimary {
		t.Errorf("single-profile: State=%v LiveRole=%v, want ACTIVE_PRIMARY/primary", snap.State, snap.LiveRole)
	}
	if _, err := os.Stat(paths.PretestConfig); err == nil {
		t.Error("single-profile mode should not have spun an isolated pretest")
	}

	cancel()
	select {
	case err := <-runErr:
		if err != context.Canceled {
			t.Errorf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(20 * time.Second): // prod.Stop() on the fake xray can be slow to reap
		t.Fatal("Run did not return after cancel")
	}
}

// TestDaemon_Run_SingleNaiveProfile is TestDaemon_Run_SingleProfile's
// sibling for a naive primary: proves Run's real end-to-end wiring --
// SwitchLiveTo at startup, stopAll on the way out -- actually starts and
// stops a production naive sidecar, not just that the lower-level
// realActions methods do in isolation.
func TestDaemon_Run_SingleNaiveProfile(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{naiveProfile("solo")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 0 // no separate backup

	paths := Paths{
		XrayBinary:       os.Args[0],
		NaiveBinary:      os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	snap, ran := d.Snapshot(ctx)
	if !ran {
		t.Fatal("Snapshot: daemon reported not running in single-profile mode")
	}
	if snap.State != StateActivePrimary || snap.LiveRole != RolePrimary {
		t.Errorf("single-profile: State=%v LiveRole=%v, want ACTIVE_PRIMARY/primary", snap.State, snap.LiveRole)
	}
	if d.actions.prodNaive == nil {
		t.Fatal("expected a naive sidecar for the naive primary profile")
	}
	waitUntil(t, time.Second, d.actions.prodNaive.Running)

	cancel()
	select {
	case err := <-runErr:
		if err != context.Canceled {
			t.Errorf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	if d.actions.prodNaive != nil && d.actions.prodNaive.Running() {
		t.Error("expected the naive sidecar to be stopped once Run returned (Run's stopAll)")
	}
}

// TestDaemon_Run_StopsWhatItStarted: also on the ways out that come before
// production is up. The daemon of a fresh install starts without a profile, and
// the first `setup` is applied live; an ordinary stop then left that xray running,
// for the next daemon to put a second one next to it.
func TestDaemon_Run_StopsWhatItStarted(t *testing.T) {
	for name, atStart := range map[string]*config.Config{
		"the profile comes later": config.Default(),
		"xray cannot be started":  naiveConfig(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			paths := helperPaths(dir)
			paths.XrayBinary, paths.NaiveBinary = os.Args[0], os.Args[0]
			hasXray := atStart.Primary() == nil
			if !hasXray {
				paths.ProductionConfig = filepath.Join(dir, "missing", "production.json")
			}
			d := NewDaemon(paths, atStart)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- d.Run(ctx) }()
			if !d.ReloadConfig(ctx, naiveConfig()) {
				t.Fatal("the daemon did not take the config")
			}
			var xray, naive *xrayctl.Supervisor
			d.do(ctx, func(context.Context) { xray, naive = d.actions.prod, d.actions.prodNaive })
			if naive == nil {
				t.Fatal("no naive has been started")
			}
			waitUntil(t, 10*time.Second, func() bool { return naive.Running() && xray.Running() == hasXray })

			cancel()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("Run did not return after cancel")
			}
			if xray.Running() || naive.Running() {
				t.Errorf("after Run: xray running: %v, naive running: %v", xray.Running(), naive.Running())
			}
		})
	}
}

// TestRealActions_SwitchLiveTo_NaiveProfile_StartsSidecarAndPointsXrayAtIt
// covers the actual sidecar wiring: a naive primary starts a `naive`
// sidecar, and the generated production xray config carries a plain socks
// outbound pointed at that sidecar's local port -- not the naive server's
// own address/credentials, which must never reach xray's config at all.
func TestRealActions_SwitchLiveTo_NaiveProfile_StartsSidecarAndPointsXrayAtIt(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{naiveProfile("primary")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 0

	paths := Paths{
		XrayBinary:       os.Args[0],
		NaiveBinary:      os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	a := newRealActions(paths, cfg)
	defer a.prod.Stop()
	defer a.stopProdNaive()

	if err := a.SwitchLiveTo(context.Background(), RolePrimary); err != nil {
		t.Fatalf("SwitchLiveTo: %v", err)
	}
	if a.prodNaive == nil {
		t.Fatal("expected a naive sidecar for a naive primary profile")
	}
	waitUntil(t, time.Second, a.prodNaive.Running)

	data, err := os.ReadFile(paths.ProductionConfig)
	if err != nil {
		t.Fatalf("reading production config: %v", err)
	}
	var decoded struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(decoded.Outbounds) == 0 || decoded.Outbounds[0].Protocol != "socks" {
		t.Fatalf("first outbound = %#v, want a socks outbound to the sidecar", decoded.Outbounds)
	}
	server := decoded.Outbounds[0].Settings
	if server.Address != "127.0.0.1" || server.Port != a.naiveProdPort() {
		t.Errorf("outbound socks server = %s:%d, want 127.0.0.1:%d", server.Address, server.Port, a.naiveProdPort())
	}
	if strings.Contains(string(data), "naive.invalid") || strings.Contains(string(data), "s3cret") {
		t.Errorf("naive server address/credentials leaked into the xray config: %s", data)
	}

	// The password is not an argument of the sidecar, where /proc/<pid>/cmdline
	// shows it to every local process: it is in a file that is the owner's alone.
	settings := naiveSettingsPath(paths, naiveProdName)
	if got := a.prodNaive.Args; len(got) != 1 || got[0] != settings {
		t.Errorf("the sidecar's arguments = %q, want its settings file alone", got)
	}
	info, err := os.Stat(settings)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("the settings are %v, want them readable by the owner alone", info.Mode().Perm())
	}
	var written struct{ Listen, Proxy, Log string }
	raw, _ := os.ReadFile(settings)
	if err := json.Unmarshal(raw, &written); err != nil {
		t.Fatalf("the settings are not JSON: %v\n%s", err, raw)
	}
	wantListen := "socks://127.0.0.1:" + strconv.Itoa(a.naiveProdPort())
	p := cfg.Profiles[0]
	wantProxy := "https://" + p.User + ":" + p.Password + "@" + p.Address + ":" + strconv.Itoa(p.Port)
	if written.Listen != wantListen || written.Proxy != wantProxy {
		t.Errorf("the settings = %+v, want listen %s and proxy %s", written, wantListen, wantProxy)
	}

	a.stopProdNaive()
	if _, err := os.Stat(settings); !os.IsNotExist(err) {
		t.Errorf("the settings of a sidecar that was stopped are still there (%v)", err)
	}
}

// A file that was there with a looser mode is replaced by one that is the
// owner's alone. The password is never in the file that anybody could read:
// written into it and tightened afterwards (os.WriteFile keeps the mode of a
// file it finds), it was there for whoever had the file open already.
func TestWriteNaiveSettings_TightensAFileThatWasThere(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no such modes there")
	}
	path := filepath.Join(t.TempDir(), "naive-production.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	p := naiveProfile("primary")
	if err := writeNaiveSettings(path, 1090, &p); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v (%v), want 0600", info.Mode().Perm(), err)
	}
	if now, _ := os.ReadFile(path); !strings.Contains(string(now), p.Password) {
		t.Fatalf("the settings are not in the file: %s", now)
	}
	if seen, err := io.ReadAll(reader); err != nil || string(seen) != "{}" {
		t.Errorf("whoever had the old file open reads %q (%v), want what it held before", seen, err)
	}
}

// TestRealActions_SwitchLiveTo_LeavingNaiveStopsSidecar covers the reverse
// direction: switching production from a naive profile to a vless one
// must stop the now-unneeded sidecar, not leak it.
func TestRealActions_SwitchLiveTo_LeavingNaiveStopsSidecar(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		naiveProfile("primary"),
		{UUID: "b", Address: "backup.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup"},
	}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1

	paths := Paths{
		XrayBinary:       os.Args[0],
		NaiveBinary:      os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	a := newRealActions(paths, cfg)
	defer a.prod.Stop()
	defer a.stopProdNaive()

	if err := a.SwitchLiveTo(context.Background(), RolePrimary); err != nil {
		t.Fatalf("SwitchLiveTo(primary): %v", err)
	}
	sidecar := a.prodNaive
	if sidecar == nil {
		t.Fatal("expected a naive sidecar after switching to the naive primary")
	}

	if err := a.SwitchLiveTo(context.Background(), RoleBackup); err != nil {
		t.Fatalf("SwitchLiveTo(backup): %v", err)
	}
	if a.prodNaive != nil {
		t.Error("expected prodNaive to be cleared after switching to a vless profile")
	}
	if sidecar.Running() {
		t.Error("expected the old naive sidecar to be stopped after switching to a vless profile")
	}
}

// TestRealActions_SwitchLiveTo_NaiveProfile_MissingBinaryErrors: an unset
// NaiveBinary must fail clearly before touching the production xray
// process at all -- not fall through to writing a config with no working
// egress and restarting xray onto it.
func TestRealActions_SwitchLiveTo_NaiveProfile_MissingBinaryErrors(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{naiveProfile("primary")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 0

	paths := Paths{
		XrayBinary:       os.Args[0],
		NaiveBinary:      "", // deliberately unset
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	a := newRealActions(paths, cfg)

	err := a.SwitchLiveTo(context.Background(), RolePrimary)
	if err == nil {
		t.Fatal("expected an error when NaiveBinary isn't configured")
	}
	if !strings.Contains(err.Error(), "naive") {
		t.Errorf("error = %q, want it to mention naive", err.Error())
	}
	if a.prod.Running() {
		t.Error("production xray should not have been started after a failed naive sidecar start")
	}
}

// TestRealActions_StartIsolatedPretest_NaiveProfile covers the pretest
// (recovery-testing) side: a naive primary gets its own sidecar on the
// distinct pretest port, and StopIsolatedPretest tears it down alongside
// the pretest xray instance.
func TestRealActions_StartIsolatedPretest_NaiveProfile(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{naiveProfile("primary")}
	cfg.PrimaryIndex = 0

	paths := Paths{
		XrayBinary:    os.Args[0],
		NaiveBinary:   os.Args[0],
		PretestConfig: filepath.Join(dir, "pretest.json"),
		Env:           []string{"FAILOVER_TEST_HELPER=1"},
	}
	a := newRealActions(paths, cfg)
	defer func() { _ = a.StopIsolatedPretest(context.Background()) }()

	if err := a.StartIsolatedPretest(context.Background()); err != nil {
		t.Fatalf("StartIsolatedPretest: %v", err)
	}
	if a.pretestNaive == nil {
		t.Fatal("expected a naive sidecar for the pretest instance")
	}
	waitUntil(t, time.Second, a.pretestNaive.Running)
	if a.naivePretestPort() == a.naiveProdPort() {
		t.Fatal("test invariant broken: pretest and production naive ports must differ")
	}

	data, err := os.ReadFile(paths.PretestConfig)
	if err != nil {
		t.Fatalf("reading pretest config: %v", err)
	}
	if !strings.Contains(string(data), strconv.Itoa(a.naivePretestPort())) {
		t.Errorf("pretest config does not reference the naive pretest sidecar port %d:\n%s", a.naivePretestPort(), data)
	}

	if err := a.StopIsolatedPretest(context.Background()); err != nil {
		t.Fatalf("StopIsolatedPretest: %v", err)
	}
	if a.pretestNaive != nil {
		t.Error("expected pretestNaive to be cleared after StopIsolatedPretest")
	}
}

func TestFailoverConfig_CopiesFromConfigPackage(t *testing.T) {
	src := config.FailoverConfig{
		FailuresRequired:          3,
		RecoverySuccessesRequired: 3,
		CooldownCycles:            2,
		RollbackBackoffSeconds:    300,
	}
	got := failoverConfig(src)
	want := Config{FailuresRequired: 3, RecoverySuccessesRequired: 3, CooldownCycles: 2, RollbackBackoffSeconds: 300}
	if got != want {
		t.Errorf("failoverConfig(%+v) = %+v, want %+v", src, got, want)
	}
}

// TestRealActions_ProbeLive_BoundedByCheckInterval is the regression
// test for a real incident: a router went silent for 17+ minutes with
// no recovery. One contributing cause was that Probe's own
// Retries/RetryDelay/FallbackURLs have no ceiling on their *sum* -- a
// single ProbeLive call, and so a single Tick, could run for several
// times CheckIntervalSeconds. Since Daemon.Run is one goroutine that
// also services Snapshot/ForceSwitch between ticks (and the bot-control
// agent's heartbeat reads Snapshot), a slow Tick delayed everything else
// the daemon does. ProbeLive/ProbeBoth now wrap the whole call in a
// context.WithTimeout(ctx, probeTimeout()) -- this proves that actually
// bounds it, using a retry/fallback config that would take 30+ seconds
// if that wrap were removed.
func TestRealActions_ProbeLive_BoundedByCheckInterval(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	freeSOCKSAddr := ln.Addr().String()
	ln.Close() // freed -- guaranteed nothing answers on it

	_, portStr, _ := net.SplitHostPort(freeSOCKSAddr)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parsing port %q: %v", portStr, err)
	}

	cfg := config.Default()
	cfg.Failover.CheckIntervalSeconds = 1 // the ceiling under test
	cfg.Failover.SOCKSPort = port
	cfg.Failover.HealthCheckURL = "https://example.invalid/"
	cfg.Failover.HealthCheckFallbackURLs = []string{"https://example2.invalid/", "https://example3.invalid/"}
	cfg.Failover.CheckRetries = 5
	cfg.Failover.CheckRetryDelaySeconds = 2 // retries alone: 10s+ per URL, 30s+ across all 3 if unbounded

	actions := newRealActions(Paths{}, cfg)

	start := time.Now()
	err = actions.ProbeLive(context.Background())
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error -- nothing is listening on the SOCKS port")
	}
	if elapsed > 5*time.Second {
		t.Errorf("ProbeLive took %v, want it bounded by ~CheckIntervalSeconds (1s), not by Retries*RetryDelay*len(URLs) (30s+)", elapsed)
	}

	// The failed probe was recorded for the doctor history.
	if len(actions.probes) != 1 {
		t.Fatalf("probes recorded = %d, want 1", len(actions.probes))
	}
	if p := actions.probes[0]; p.OK || !p.Live || p.Reason == "" {
		t.Errorf("recorded probe = %+v, want OK=false Live=true and a non-empty Reason", p)
	}
}

func TestClassifyProbeErr(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{context.DeadlineExceeded, "таймаут"},
		{errors.New("probe request failed: dial tcp: i/o timeout"), "таймаут"},
		{errors.New("probe request failed: connect: connection refused"), "отказ соединения"},
		{errors.New("probe request failed: dial tcp: lookup x: no such host"), "DNS"},
		{errors.New("connecting to SOCKS5 proxy 127.0.0.1:1080: connection refused"), "SOCKS"},
		{errors.New("probe returned status 503 Service Unavailable"), "HTTP 503"},
		{errors.New("read: connection reset by peer"), "сброс соединения"},
		{errors.New("something else entirely"), "ошибка"},
	}
	for _, c := range cases {
		if got := classifyProbeErr(c.err); got != c.want {
			t.Errorf("classifyProbeErr(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

func TestRecordProbe_BoundsHistory(t *testing.T) {
	a := &realActions{}
	for i := 0; i < maxProbes+15; i++ {
		a.recordProbe(probeResult(true, time.Now(), nil))
	}
	if len(a.probes) != maxProbes {
		t.Errorf("probes len = %d, want it capped at %d", len(a.probes), maxProbes)
	}
}

func TestRecordTransition_AttachesLastProbeReason(t *testing.T) {
	a := &realActions{}
	a.recordProbe(probeResult(true, time.Now(), errors.New("probe request failed: dial tcp: i/o timeout")))
	d := &Daemon{actions: a, machine: NewMachine(Config{}, a, nil, StateActivePrimary), events: make(chan Event, 1)}

	d.recordTransition(StateActivePrimary, StateCooldown)

	select {
	case ev := <-d.events:
		if ev.Detail != "таймаут" {
			t.Errorf("Detail = %q, want таймаут", ev.Detail)
		}
	default:
		t.Fatal("no event emitted")
	}

	// A transition not triggered by a probe failure (the last probe was
	// OK) carries no Detail.
	a.recordProbe(probeResult(true, time.Now(), nil))
	d.recordTransition(StateConfirmingRecovery, StateCooldown)
	select {
	case ev := <-d.events:
		if ev.Detail != "" {
			t.Errorf("Detail = %q, want empty after a successful probe", ev.Detail)
		}
	default:
		t.Fatal("no event emitted")
	}
}

func TestDaemon_ForceSwitchAndState_NotRunning(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{{UUID: "u", Address: "a", Port: 443, Network: "tcp", Security: "none", Encryption: "none"}}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 0
	d := NewDaemon(Paths{}, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := d.ForceSwitch(ctx, RolePrimary); err == nil {
		t.Error("expected ForceSwitch to error when Run is not active")
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if _, ran := d.State(ctx2); ran {
		t.Error("expected State to report not-running when Run is not active")
	}
}

// A command that Run has taken is not one that "the daemon is not running" for,
// whatever the caller's patience: it is carried out. The test plays Run's part.
func TestDaemon_CommandTakenButNotFinishedInTime(t *testing.T) {
	d := NewDaemon(Paths{}, config.Default())

	// nobody is the caller that finds no Run to take its command.
	nobody := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 50*time.Millisecond)
	}
	// taken is the caller whose time is up the moment Run has taken its command;
	// then calls what Run does with it.
	taken := func(then func(daemonCommand)) context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			cmd := <-d.commands
			cancel()
			then(cmd)
		}()
		return ctx
	}
	never := func(daemonCommand) {}

	ctx, cancel := nobody()
	if v, out := ask(ctx, d, func(context.Context) int { return 7 }); out != notTaken || v != 0 {
		t.Errorf("with nobody to take it: %d, outcome %d, want 0 and notTaken", v, out)
	}
	cancel()

	// The caller leaves without an answer, and fn still runs to its end, with
	// nobody waiting for what it returns.
	hold, ran := make(chan struct{}), make(chan struct{})
	ctx = taken(func(cmd daemonCommand) {
		<-hold
		cmd.fn(context.Background())
		close(ran)
	})
	if v, out := ask(ctx, d, func(context.Context) int { return 7 }); out != pending || v != 0 {
		t.Errorf("taken and not finished: %d, outcome %d, want 0 and pending", v, out)
	}
	close(hold)
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("fn is stuck handing its result to a caller that has left")
	}

	go func() { (<-d.commands).fn(context.Background()) }()
	if v, out := ask(context.Background(), d, func(context.Context) int { return 7 }); out != finished || v != 7 {
		t.Errorf("taken and finished: %d, outcome %d, want 7 and finished", v, out)
	}

	// What the callers make of it.
	if err := d.ForceSwitch(taken(never), RolePrimary); !errors.Is(err, ErrPending) {
		t.Errorf("ForceSwitch, taken and not finished: %v, want ErrPending", err)
	}
	ctx, cancel = nobody()
	if err := d.ForceSwitch(ctx, RolePrimary); err == nil || errors.Is(err, ErrPending) {
		t.Errorf("ForceSwitch with nobody to take it: %v, want \"not running\"", err)
	}
	cancel()
	if !d.ReloadConfig(taken(never), config.Default()) {
		t.Error("ReloadConfig, taken and not finished: false, which tells the caller to restart the daemon")
	}
	if _, ok := d.State(taken(never)); ok {
		t.Error("State, taken and not finished: reported a state it was never given")
	}
}

func TestDaemon_ReloadConfig_NotRunning(t *testing.T) {
	cfg := config.Default()
	d := NewDaemon(Paths{}, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if d.ReloadConfig(ctx, config.Default()) {
		t.Error("expected ReloadConfig to report not-running when Run is not active")
	}
}

// TestDaemon_ReloadConfig is the regression test for a documented, known
// gap (daemon.go's own Run doc comment): a CLI command like `keenetic-
// xray setup` runs as its own process, saves config.json, and exits --
// the *running* daemon process never notices unless it's fully
// restarted. This proves ReloadConfig actually applies a config saved
// by someone else: the daemon's shared *config.Config (same pointer the
// test's own cfg variable holds -- ReloadConfig doesn't hand back a new
// one, it mutates in place) reflects the reloaded backup profile, the
// SOCKS port realActions caches at startup gets refreshed, and -- since
// this test forces itself onto backup first -- the supervised xray-core
// process actually gets regenerated and restarted against the *new*
// backup profile, not silently left running the stale one.
func TestDaemon_ReloadConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary"},
		{UUID: "b1", Address: "backup1.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup1"},
	}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	cfg.Failover.CheckIntervalSeconds = 60  // quiet: no automatic ticks during the test
	cfg.Failover.FailuresRequired = 1 << 30 // and never fail over on its own anyway

	prodPath := filepath.Join(dir, "production.json")
	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: prodPath,
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	// Force onto backup1 first, so the reload below has to actually
	// regenerate xray-production.json for the change to show up there.
	if err := d.ForceSwitch(ctx, RoleBackup); err != nil {
		t.Fatalf("ForceSwitch(backup): %v", err)
	}

	fresh := config.Default()
	fresh.Profiles = []config.Profile{
		cfg.Profiles[0],
		{UUID: "b2", Address: "backup2.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup2"},
	}
	fresh.PrimaryIndex, fresh.BackupIndex = 0, 1
	fresh.Failover = cfg.Failover
	fresh.Failover.SOCKSPort = 19191 // distinct from Default's 1080 -- proves the derived field refreshes too

	if !d.ReloadConfig(ctx, fresh) {
		t.Fatal("ReloadConfig reported the daemon not running")
	}

	if b := cfg.Backup(); b == nil || b.Remark != "backup2" {
		t.Errorf("cfg.Backup() after reload = %+v, want backup2 -- ReloadConfig mutates the shared *Config in place", b)
	}
	if got := d.actions.proxy.Host; got != "127.0.0.1:19191" {
		t.Errorf("actions.proxy.Host = %q, want it refreshed to the reloaded SOCKS port", got)
	}

	data, err := os.ReadFile(prodPath)
	if err != nil {
		t.Fatalf("reading production config: %v", err)
	}
	if !strings.Contains(string(data), "backup2.invalid") {
		t.Errorf("production config = %s, want it regenerated for the reloaded backup profile (backup2.invalid)", data)
	}

	fresh.Proxy0.Protocol = "http"
	fresh.Failover.SOCKSDisabled = true
	if !d.ReloadConfig(ctx, fresh) {
		t.Fatal("HTTP-only reload failed")
	}
	if got := d.actions.proxy.String(); got != "http://127.0.0.1:1081" {
		t.Errorf("live probes still use %s", got)
	}
	if got := productionListen(t, prodPath); len(got) != 1 || got["http"] != "0.0.0.0" {
		t.Fatalf("want only HTTP after reload, got %v", got)
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

// TestDaemon_ReloadConfig_ResetsHealthCheckTicker is the regression test
// for FAIL-01's second part: the health-check ticker Run creates at
// startup used to keep firing on its original CheckIntervalSeconds
// forever, even after ReloadConfig changed it -- d.machine.cfg picked up
// the new value, but the real time.Ticker never did, until a process
// restart. Starts on a slow interval (nothing should tick on its own
// during setup), reloads to a fast one, and confirms a probe actually
// happens soon after -- proof the ticker itself was reset, not just the
// config it reads from.
func TestDaemon_ReloadConfig_ResetsHealthCheckTicker(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary"},
		{UUID: "b", Address: "backup.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup"},
	}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	cfg.Failover.CheckIntervalSeconds = 60 // slow -- must not tick on its own within this test's window

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	before, ran := d.Snapshot(ctx)
	if !ran {
		t.Fatal("daemon did not become ready")
	}
	baseline := len(before.Probes)

	fresh := config.Default()
	fresh.Profiles = cfg.Profiles
	fresh.PrimaryIndex, fresh.BackupIndex = 0, 1
	fresh.Failover = cfg.Failover
	fresh.Failover.CheckIntervalSeconds = 1 // fast -- the ticker itself must adopt this

	if !d.ReloadConfig(ctx, fresh) {
		t.Fatal("ReloadConfig reported the daemon not running")
	}

	ticked := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if snap, _ := d.Snapshot(ctx); len(snap.Probes) > baseline {
			ticked = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ticked {
		t.Error("no probe happened within 5s of reloading to a 1s check interval -- the ticker was not reset")
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

// TestDaemon_ReloadConfig_SingleProfile_NoBackup is the regression test for
// a real bug found live on hardware (2026-09-14): ReloadConfig used to only
// regenerate xray-production.json and restart the supervised xray-core
// child when *both* a primary and a backup profile were configured. A
// single-profile setup (Run's own "no backup -- supervising primary, no
// automatic switching" mode, a normal and supported configuration) has no
// backup by design, so every CLI command that saves config.json and then
// SIGHUPs the running daemon for a live reload (see cmd/keenetic-xray's
// applyDaemonChange, which prints "применено на лету (рестарт не нужен)")
// silently no-opped on the actual xray-core process: the config on disk
// changed, but the already-running child never saw it, contradicting the
// CLI's own "no restart needed" message. Confirmed on real hardware: the
// adaptive-routing transparent inbound only started accepting connections
// after a full daemon restart, never after `transport adaptive on`'s live
// reload. This proves a single-profile reload now regenerates the live
// config too.
func TestDaemon_ReloadConfig_SingleProfile_NoBackup(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary"},
	}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = -1 // no backup -- single-profile mode
	cfg.Failover.CheckIntervalSeconds = 60
	cfg.Failover.FailuresRequired = 1 << 30

	prodPath := filepath.Join(dir, "production.json")
	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: prodPath,
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	// State() round-trips through d.do(), which Run only starts serving
	// after its own initial SwitchLiveTo(RolePrimary) call has returned --
	// so this also proves the daemon has already written the first
	// production.json (for primary.invalid) before ReloadConfig below.
	if _, ran := d.State(ctx); !ran {
		t.Fatal("State reported the daemon not running")
	}

	fresh := config.Default()
	fresh.Profiles = []config.Profile{
		{UUID: "p2", Address: "primary2.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary2"},
	}
	fresh.PrimaryIndex = 0
	fresh.BackupIndex = -1
	fresh.Failover = cfg.Failover

	if !d.ReloadConfig(ctx, fresh) {
		t.Fatal("ReloadConfig reported the daemon not running")
	}

	data, err := os.ReadFile(prodPath)
	if err != nil {
		t.Fatalf("reading production config: %v", err)
	}
	if !strings.Contains(string(data), "primary2.invalid") {
		t.Errorf("production config = %s, want it regenerated for the reloaded primary profile (primary2.invalid) even with no backup configured", data)
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

// rotateBackupCandidate calls realActions.RotateBackupCandidate on the
// Run goroutine via d.do(), the same serialization ForceSwitch/Snapshot/
// ReloadConfig themselves use. Calling it directly from a test's own
// goroutine while Run is concurrently active is a real data race against
// Run's own startup-time SwitchLiveTo (and any live Tick) -- caught by
// -race in CI even though it never flakes locally without -race.
func rotateBackupCandidate(t *testing.T, ctx context.Context, d *Daemon) bool {
	t.Helper()
	var got bool
	if !d.do(ctx, func(context.Context) { got = d.actions.RotateBackupCandidate() }) {
		t.Fatal("d.do: Run is not active")
	}
	return got
}

// poolProfile is a minimal valid plain-VLESS profile for the backup-pool
// rotation tests below -- same shape as the literals already used
// throughout this file (e.g. TestDaemon_ReloadConfig), just factored out
// since these tests need more than two.
func poolProfile(uuid, remark string) config.Profile {
	return config.Profile{
		UUID: uuid, Address: remark + ".invalid", Port: 443,
		Network: "tcp", Security: "none", Encryption: "none", Remark: remark,
	}
}

func TestRealActions_RotateBackupCandidate_SkipsInvalidProfile(t *testing.T) {
	cfg := config.Default()
	stale := config.Profile{Protocol: "amneziawg", Address: "old.invalid", Port: 443,
		AWG: &config.AmneziaWGParams{PrivateKey: "a", PeerPublicKey: "b", Jc: "129"}}
	cfg.Profiles = []config.Profile{poolProfile("a", "primary"), poolProfile("b", "backup"),
		stale, poolProfile("c", "working")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	a := newRealActions(Paths{}, cfg)
	if !a.RotateBackupCandidate() || a.currentBackup() != &cfg.Profiles[3] {
		t.Fatal("did not skip the invalid inactive profile")
	}
	if a.RotateBackupCandidate() {
		t.Fatal("rotated to an invalid profile after the pool ran out")
	}
}

// TestRealActions_RotateBackupCandidate_PicksUntriedPoolProfiles is a
// pure-logic test of the ephemeral pool fallback (see realActions' own
// doc comment on backupOverride) -- no xray process involved, just
// newRealActions + cfg.Profiles.
func TestRealActions_RotateBackupCandidate_PicksUntriedPoolProfiles(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		poolProfile("p", "primary"),
		poolProfile("b1", "backup1"),
		poolProfile("b2", "backup2"),
		poolProfile("b3", "backup3"),
	}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	a := newRealActions(Paths{}, cfg)

	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		if !a.RotateBackupCandidate() {
			t.Fatalf("round %d: RotateBackupCandidate() = false, want a candidate still available", i)
		}
		if a.backupOverride == nil {
			t.Fatalf("round %d: backupOverride is nil after a successful rotation", i)
		}
		key := a.backupOverride.ImportKey()
		if key == cfg.Profiles[0].ImportKey() {
			t.Fatalf("round %d: rotated onto primary itself", i)
		}
		if seen[key] {
			t.Fatalf("round %d: rotated onto %q again, already tried this episode", i, a.backupOverride.Remark)
		}
		seen[key] = true
	}
	// Both non-primary, non-configured-backup candidates (backup2,
	// backup3) have now been tried; only the pool of 4 total is
	// exhausted after also having started from backup1 (configured, thus
	// marked tried on the first rotation).
	if a.RotateBackupCandidate() {
		t.Fatalf("3rd rotation should have exhausted the pool (primary + backup1 + backup2 + backup3, 3 of which are eligible), got a candidate: %+v", a.backupOverride)
	}
}

// TestRealActions_CurrentBackup_FallsBackToConfigured checks the read
// side: with no override active, currentBackup must return the
// genuinely configured backup, not nil or a stale value.
func TestRealActions_CurrentBackup_FallsBackToConfigured(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{poolProfile("p", "primary"), poolProfile("b1", "backup1"), poolProfile("b2", "backup2")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	a := newRealActions(Paths{}, cfg)

	if got := a.currentBackup(); got == nil || got.Remark != "backup1" {
		t.Fatalf("currentBackup() = %+v, want the configured backup1", got)
	}
	a.RotateBackupCandidate()
	if got := a.currentBackup(); got == nil || got.Remark == "backup1" {
		t.Fatalf("currentBackup() after a rotation = %+v, want the override, not the stale configured backup", got)
	}
}

// TestDaemon_ForceSwitch_ToBackup_ClearsStaleOverride: an explicit
// operator "run on backup now" must always mean the actually-configured
// backup, never a leftover pool substitute from an earlier automatic
// "both slots down" episode the operator doesn't know about.
func TestDaemon_ForceSwitch_ToBackup_ClearsStaleOverride(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		poolProfile("p", "primary"),
		poolProfile("b1", "backup1"),
		poolProfile("b2", "backup2"),
	}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	cfg.Failover.CheckIntervalSeconds = 60
	cfg.Failover.FailuresRequired = 1 << 30

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	// Simulate an in-progress "both slots down" episode having already
	// substituted backup2 in for the configured backup1.
	if !rotateBackupCandidate(t, ctx, d) {
		t.Fatal("RotateBackupCandidate() = false, want backup2 to be available")
	}
	if d.actions.backupOverride == nil || d.actions.backupOverride.Remark != "backup2" {
		t.Fatalf("backupOverride = %+v, want backup2", d.actions.backupOverride)
	}

	if err := d.ForceSwitch(ctx, RoleBackup); err != nil {
		t.Fatalf("ForceSwitch(backup): %v", err)
	}
	if d.actions.backupOverride != nil {
		t.Errorf("backupOverride = %+v after an explicit ForceSwitch(backup), want nil", d.actions.backupOverride)
	}
	data, err := os.ReadFile(paths.ProductionConfig)
	if err != nil {
		t.Fatalf("reading production config: %v", err)
	}
	if !strings.Contains(string(data), "backup1.invalid") {
		t.Errorf("production config = %s, want the actually-configured backup1, not the stale backup2 override", data)
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

// TestDaemon_ReloadConfig_ClearsStaleOverride: a fresh config (the
// operator just repointed backup via 🔗 Источники/sub_set*) must win
// immediately over an ephemeral pool substitute a prior automatic
// episode happened to land on.
func TestDaemon_ReloadConfig_ClearsStaleOverride(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		poolProfile("p", "primary"),
		poolProfile("b1", "backup1"),
		poolProfile("b2", "backup2"),
	}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	cfg.Failover.CheckIntervalSeconds = 60
	cfg.Failover.FailuresRequired = 1 << 30

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	if !rotateBackupCandidate(t, ctx, d) {
		t.Fatal("RotateBackupCandidate() = false, want backup2 to be available")
	}

	fresh := config.Default()
	fresh.Profiles = []config.Profile{cfg.Profiles[0], poolProfile("b3", "backup3")}
	fresh.PrimaryIndex, fresh.BackupIndex = 0, 1
	fresh.Failover = cfg.Failover

	if !d.ReloadConfig(ctx, fresh) {
		t.Fatal("ReloadConfig reported the daemon not running")
	}
	if d.actions.backupOverride != nil {
		t.Errorf("backupOverride = %+v after ReloadConfig, want nil", d.actions.backupOverride)
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

// TestDaemon_OnBackupRotate_EmitsEvent checks the chat-facing side:
// RotateBackupCandidate succeeding (or exhausting the pool) must reach
// Daemon.Events() as EventBackupRotated, the same wiring path
// noteXrayCrash/recordTransition already use.
func TestDaemon_OnBackupRotate_EmitsEvent(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{poolProfile("p", "primary"), poolProfile("b1", "backup1")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	cfg.Failover.CheckIntervalSeconds = 60
	cfg.Failover.FailuresRequired = 1 << 30

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	select {
	case ev := <-d.Events():
		if ev.Kind != EventDaemonStart {
			t.Fatalf("first event Kind = %v, want EventDaemonStart", ev.Kind)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no EventDaemonStart emitted")
	}

	// backup1 is the only candidate besides primary -- this call exhausts
	// the pool immediately, exercising the to==nil branch of noteBackupRotate.
	if got := rotateBackupCandidate(t, ctx, d); got {
		t.Fatalf("RotateBackupCandidate() = true, want false (only primary+backup1 configured, nothing else to rotate to)")
	}
	select {
	case ev := <-d.Events():
		if ev.Kind != EventBackupRotated {
			t.Errorf("event Kind = %v, want EventBackupRotated", ev.Kind)
		}
		if !strings.Contains(ev.Detail, "backup1") {
			t.Errorf("event Detail = %q, want it to name backup1", ev.Detail)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no EventBackupRotated emitted after an exhausted rotation")
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

func TestDaemon_Snapshot(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary"},
		{UUID: "b", Address: "backup.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup"},
	}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	cfg.Failover.CheckIntervalSeconds = 60  // quiet: no automatic ticks during the test
	cfg.Failover.FailuresRequired = 1 << 30 // and never fail over on its own anyway

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	// Snapshot blocks on the command channel until Run's select loop is
	// live, which is after Run's initial SwitchLiveTo(primary) -- so
	// LiveRole is already primary here without an explicit wait.
	snap, ran := d.Snapshot(ctx)
	if !ran {
		t.Fatal("Snapshot: daemon reported not running")
	}
	if snap.State != StateActivePrimary {
		t.Errorf("State = %v, want ACTIVE_PRIMARY", snap.State)
	}
	if snap.LiveRole != RolePrimary {
		t.Errorf("LiveRole = %v, want primary", snap.LiveRole)
	}
	if snap.StartedAt.IsZero() {
		t.Error("StartedAt is zero")
	}

	if err := d.ForceSwitch(ctx, RoleBackup); err != nil {
		t.Fatalf("ForceSwitch(backup): %v", err)
	}
	snap, _ = d.Snapshot(ctx)
	if snap.LiveRole != RoleBackup {
		t.Errorf("after ForceSwitch(backup), LiveRole = %v, want backup", snap.LiveRole)
	}
	if len(snap.Transitions) == 0 {
		t.Fatal("no transitions recorded after a forced switch")
	}
	last := snap.Transitions[len(snap.Transitions)-1]
	if last.To != StateActiveBackup {
		t.Errorf("last transition To = %v, want ACTIVE_BACKUP", last.To)
	}
	if last.At.IsZero() {
		t.Error("transition timestamp is zero")
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

func TestDaemon_EmitsEvents(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary"},
		{UUID: "b", Address: "backup.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup"},
	}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	cfg.Failover.CheckIntervalSeconds = 60
	cfg.Failover.FailuresRequired = 1 << 30

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	select {
	case ev := <-d.Events():
		if ev.Kind != EventDaemonStart {
			t.Errorf("first event Kind = %v, want EventDaemonStart", ev.Kind)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no EventDaemonStart emitted")
	}

	if err := d.ForceSwitch(ctx, RoleBackup); err != nil {
		t.Fatalf("ForceSwitch(backup): %v", err)
	}
	select {
	case ev := <-d.Events():
		if ev.Kind != EventFailover || ev.To != StateActiveBackup {
			t.Errorf("event after switch = %+v, want EventFailover -> ACTIVE_BACKUP", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no EventFailover emitted after ForceSwitch")
	}

	cancel()
	select {
	case <-runErr:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}
}

// TestDaemon_ForceSwitchAndStateConcurrentWithRun is the actual
// concurrency-safety test: it calls ForceSwitch/State from a separate
// goroutine while Run's own tick loop is simultaneously live (fast
// ticks, so real concurrent activity happens, not just a single quiet
// moment) -- this is what `go test -race` is for. Machine's fields must
// never be touched by two goroutines at once; if a future change breaks
// that, this test is what would catch it.
//
// The failover config below is tuned so the state stays put across those
// overlapping ticks: the assertions check that a force command took
// effect, not tick timing. FailuresRequired is effectively infinite so
// tickActivePrimary never fails over on its own, and forceBackup arms
// RollbackBackoffSeconds so tickActiveBackup never starts recovery
// testing for the duration of the test.
func TestDaemon_ForceSwitchAndStateConcurrentWithRun(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "primary"},
		{UUID: "b", Address: "backup.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "backup"},
	}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	cfg.Failover.CheckIntervalSeconds = 1   // fast ticks so Tick() genuinely overlaps the test's own calls
	cfg.Failover.FailuresRequired = 1 << 30 // effectively never fail over automatically (see doc comment)

	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	for i := 0; i < 6; i++ {
		role, want := RolePrimary, StateActivePrimary
		if i%2 == 1 {
			role, want = RoleBackup, StateActiveBackup
		}
		if err := d.ForceSwitch(ctx, role); err != nil {
			t.Fatalf("ForceSwitch(%v): %v", role, err)
		}
		state, ran := d.State(ctx)
		if !ran {
			t.Fatal("State: daemon reported not running while Run is active")
		}
		if state != want {
			t.Errorf("after ForceSwitch(%v), State() = %v, want %v", role, state, want)
		}
		time.Sleep(50 * time.Millisecond) // let a few ticks land in between
	}

	cancel()
	select {
	case err := <-runErr:
		if err != context.Canceled {
			t.Errorf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(20 * time.Second): // generous: platforms without SIGTERM (Windows) wait out xrayctl's 5s kill grace on each Stop()
		t.Fatal("Run did not return after ctx cancellation")
	}
}

func TestDaemon_XrayCrashLoop(t *testing.T) {
	d := NewDaemon(Paths{}, config.Default())

	// crashLoopCount crashes inside the window -> exactly one advisory.
	for i := 0; i < crashLoopCount+2; i++ {
		d.noteXrayCrash()
	}
	select {
	case ev := <-d.Events():
		if ev.Kind != EventXrayCrashLoop || ev.Detail == "" {
			t.Fatalf("event = %+v, want EventXrayCrashLoop with a Detail", ev)
		}
	default:
		t.Fatal("no crash-loop event emitted after a burst of crashes")
	}
	select {
	case ev := <-d.Events():
		t.Fatalf("a second advisory was emitted while still looping: %+v", ev)
	default:
	}

	// Simulate a full quiet window, then a fresh burst -> re-armed.
	d.crashes = []time.Time{time.Now().Add(-2 * crashLoopWindow)}
	for i := 0; i < crashLoopCount; i++ {
		d.noteXrayCrash()
	}
	select {
	case ev := <-d.Events():
		if ev.Kind != EventXrayCrashLoop {
			t.Fatalf("re-armed event = %+v", ev)
		}
	default:
		t.Fatal("crash-loop detector did not re-arm after a quiet window")
	}
}

// TestDaemon_Run_RetriesAFailedFirstStart is BOOT-03 (2026-09-27
// external review): a failed first SwitchLiveTo used to return from Run
// and end the whole daemon -- bot, reconcile and all. It must now keep
// retrying, keep answering commands meanwhile, and come up once the
// cause goes away.
func TestDaemon_Run_RetriesAFailedFirstStart(t *testing.T) {
	origMin, origMax := startRetryMin, startRetryMax
	startRetryMin, startRetryMax = 20*time.Millisecond, 80*time.Millisecond
	t.Cleanup(func() { startRetryMin, startRetryMax = origMin, origMax })

	dir := t.TempDir()
	confDir := filepath.Join(dir, "not-there-yet")
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "p", Address: "primary.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "solo"},
	}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 0 // single profile
	paths := Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(confDir, "production.json"), // unwritable until confDir exists
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"FAILOVER_TEST_HELPER=1"},
	}
	d := NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()

	time.Sleep(300 * time.Millisecond) // several failed attempts by now
	select {
	case err := <-runErr:
		t.Fatalf("Run gave up after a failed first start: %v", err)
	default:
	}
	if _, ran := d.Snapshot(ctx); !ran {
		t.Fatal("the daemon stopped answering commands while retrying the start")
	}

	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(paths.ProductionConfig); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("production never came up once its config could be written")
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-runErr:
		if err != context.Canceled {
			t.Errorf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
