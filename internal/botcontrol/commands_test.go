package botcontrol

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/tungate"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
)

// TestMain lets `go test` re-exec the test binary itself as a stand-in
// xray process for the status/switchTo tests below, which need a real
// running failover.Daemon. Mirrors the same pattern in
// internal/failover's and internal/xrayctl's own tests.
func TestMain(m *testing.M) {
	switch os.Getenv("BOTCONTROL_TEST_HELPER") {
	case "1":
		time.Sleep(time.Hour)
		return
	case "version": // `xray version`, leaving a mark for each start
		f, err := os.OpenFile(os.Getenv("BOTCONTROL_TEST_STARTS"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(3)
		}
		_, _ = f.WriteString("x")
		_ = f.Close()
		fmt.Println("Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.4 linux/arm64)")
		return
	}
	os.Exit(m.Run())
}

func testProfile(remark, addr string) config.Profile {
	return config.Profile{
		Remark: remark, UUID: "u-" + remark, Address: addr, Port: 443,
		Network: "tcp", Security: "none", Encryption: "none",
	}
}

func TestRouterHandler_ProfileList(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "a.example.com"), testProfile("backup", "b.example.com")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	h := &RouterHandler{Config: cfg}

	out, err := h.Handle(context.Background(), Command{Action: ActionProfileList})
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if !strings.Contains(out, "[primary]") || !strings.Contains(out, "[backup]") {
		t.Errorf("output missing role markers: %q", out)
	}
}

func TestRouterHandler_IncompatibleSpare(t *testing.T) {
	c := config.Default()
	c.Profiles = []config.Profile{testProfile("working", "ok.invalid"), {
		Protocol: "amneziawg", Address: "spare.invalid", Port: 443,
		AWG: &config.AmneziaWGParams{PrivateKey: "private-key", PeerPublicKey: "key", Jc: "129"},
	}}
	c.PrimaryIndex, c.BackupIndex = 0, 0
	h := &RouterHandler{Config: c}
	if got := InactiveProfileWarning(c); !strings.Contains(got, "№1") || strings.Contains(got, "private-key") {
		t.Fatalf("unexpected warning %q", got)
	}
	if !strings.Contains(h.profileList(), "требуется исправление") {
		t.Fatal("missing warning in profile list")
	}
	if _, err := h.subSetRole(context.Background(), []string{"1"}, false); err == nil || c.BackupIndex != 0 {
		t.Fatal("invalid backup was selected")
	}
	c.Profiles[1].AWG.Jc = "1"
	if got := InactiveProfileWarning(c); got != "" {
		t.Fatalf("warning after repair: %q", got)
	}
}

func TestRouterHandler_ProfileList_Empty(t *testing.T) {
	h := &RouterHandler{Config: config.Default()}
	out, err := h.Handle(context.Background(), Command{Action: ActionSubList})
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if out != "no profiles configured" {
		t.Errorf("out = %q", out)
	}
}

func TestRouterHandler_SubSetURLThenRefresh(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=tcp&security=none#alpha\n"+
			"vless://22222222-3333-4444-5555-666666666666@b.example.com:443?type=tcp&security=none#beta\n")
	}))
	defer backend.Close()

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	h := &RouterHandler{Config: cfg, ConfigPath: configPath}

	out, err := h.Handle(context.Background(), Command{Action: ActionSubSetURL, Args: []string{backend.URL}})
	if err != nil {
		t.Fatalf("sub_seturl: %v", err)
	}
	if !strings.Contains(out, "subscription URL set") {
		t.Errorf("out = %q", out)
	}

	out, err = h.Handle(context.Background(), Command{Action: ActionSubRefresh})
	if err != nil {
		t.Fatalf("sub_refresh: %v", err)
	}
	if !strings.Contains(out, "подписка: 2 профилей") {
		t.Errorf("out = %q", out)
	}

	saved, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(saved.Profiles) != 2 {
		t.Fatalf("saved Profiles = %#v, want 2 entries", saved.Profiles)
	}
}

func TestRouterHandler_ScrubsSubscriptionURLFromErrors(t *testing.T) {
	const secret = "http://127.0.0.1:1/sub/SUPERSECRETTOKEN"
	cfg := config.Default()
	cfg.Subscription = &config.Subscription{URL: secret}
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := h.Handle(ctx, Command{Action: ActionSubRefresh})
	if err == nil {
		t.Fatal("expected refresh against a dead endpoint to fail")
	}
	if strings.Contains(err.Error(), "SUPERSECRETTOKEN") || strings.Contains(err.Error(), secret) {
		t.Errorf("error leaked the subscription URL: %v", err)
	}
	if !strings.Contains(err.Error(), "<источник-URL>") {
		t.Errorf("error should carry the redaction placeholder, got: %v", err)
	}
}

func TestRouterHandler_SubRefresh_NoURLErrors(t *testing.T) {
	h := &RouterHandler{Config: config.Default()}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSubRefresh}); err == nil {
		t.Error("expected error refreshing with no subscription URL set")
	}
}

func TestRouterHandler_SubSetPrimaryBackup(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("a", "a.example.com"), testProfile("b", "b.example.com")}
	h := &RouterHandler{Config: cfg, ConfigPath: configPath}

	if _, err := h.Handle(context.Background(), Command{Action: ActionSubSetPrimary, Args: []string{"0"}}); err != nil {
		t.Fatalf("sub_setprimary: %v", err)
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSubSetBackup, Args: []string{"1"}}); err != nil {
		t.Fatalf("sub_setbackup: %v", err)
	}
	if cfg.PrimaryIndex != 0 || cfg.BackupIndex != 1 {
		t.Errorf("PrimaryIndex/BackupIndex = %d/%d, want 0/1", cfg.PrimaryIndex, cfg.BackupIndex)
	}

	if _, err := h.Handle(context.Background(), Command{Action: ActionSubSetPrimary, Args: []string{"9"}}); err == nil {
		t.Error("expected error for out-of-range index")
	}
}

func TestRouterHandler_UnknownAction(t *testing.T) {
	h := &RouterHandler{Config: config.Default()}
	if _, err := h.Handle(context.Background(), Command{Action: "not_a_real_action"}); err == nil {
		t.Error("expected error for unknown action")
	}
}

// newTestDaemon builds a failover.Daemon backed by the re-exec'd test
// binary as a stand-in xray process (see TestMain), started via Run in a
// background goroutine. Wait for the child to exit before go test removes
// the executable. On Windows a running child keeps the test binary locked.
func newTestDaemon(t *testing.T) *failover.Daemon {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "primary.invalid"), testProfile("backup", "backup.invalid")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	cfg.Failover.CheckIntervalSeconds = 60 // slow ticks -- this test doesn't need real health-check cycles

	paths := failover.Paths{
		XrayBinary:       os.Args[0],
		ProductionConfig: filepath.Join(dir, "production.json"),
		PretestConfig:    filepath.Join(dir, "pretest.json"),
		Env:              []string{"BOTCONTROL_TEST_HELPER=1"},
	}
	d := failover.NewDaemon(paths, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("test daemon did not stop")
		}
	})
	go func() { defer close(done); _ = d.Run(ctx) }()

	// Give Run a moment to reach its select loop before returning --
	// State/ForceSwitch would otherwise just block until it does anyway,
	// but this keeps the tests below from depending on that.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ran := d.State(ctx); ran {
			return d
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("daemon did not become ready in time")
	return nil
}

// The status goes out with every heartbeat, twice a minute: it must not start
// (and so unpack) the whole core each time just to name its version.
func TestRouterHandler_StatusStartsTheCoreOnce(t *testing.T) {
	starts := filepath.Join(t.TempDir(), "starts")
	h := &RouterHandler{Daemon: newTestDaemon(t), Config: config.Default(), XrayBinary: os.Args[0]}
	t.Setenv("BOTCONTROL_TEST_HELPER", "version")
	t.Setenv("BOTCONTROL_TEST_STARTS", starts)
	for i := 0; i < 3; i++ {
		out, err := h.Handle(context.Background(), Command{Action: ActionStatus})
		if err != nil || !strings.Contains(out, "xray-core: Xray 26.11.9\n") {
			t.Fatalf("status %d: %v\n%s", i, err, out)
		}
	}
	got, err := os.ReadFile(starts)
	if err != nil || len(got) != 1 {
		t.Errorf("three statuses started the core %d times (%v), want 1", len(got), err)
	}
}

func TestRouterHandler_Status(t *testing.T) {
	d := newTestDaemon(t)
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "a"), testProfile("backup", "b")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	h := &RouterHandler{Daemon: d, Config: cfg}

	out, err := h.Handle(context.Background(), Command{Action: ActionStatus})
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if !strings.Contains(out, "ACTIVE_PRIMARY") {
		t.Errorf("status output = %q, want it to mention ACTIVE_PRIMARY", out)
	}
}

func TestRouterHandler_Status_RichFields(t *testing.T) {
	d := newTestDaemon(t)
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "a"), testProfile("backup", "b")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	cfg.Proxy0.Enabled = false // this test is about status rendering, not the proxy0 default
	h := &RouterHandler{Daemon: d, Config: cfg, OptPath: t.TempDir()}

	// Poll: under full-repo `go test` parallelism the re-exec'd fake-xray
	// helper is slow to schedule, so the daemon can take a beat to reach a
	// state where status() renders every field.
	waitStatus(t, h, "uptime:", "в эфире: primary", "xray:", "proxy0: выкл")

	if err := d.ForceSwitch(context.Background(), failover.RoleBackup); err != nil {
		t.Fatalf("ForceSwitch: %v", err)
	}
	waitStatus(t, h, "в эфире: backup", "последнее переключение:", "⏳ на backup ещё 5 мин, потом проверю primary")
}

// waitStatus polls ActionStatus until its output contains every wanted
// substring, or fails after a few seconds naming what's still missing.
func waitStatus(t *testing.T, h *RouterHandler, want ...string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	var out string
	for time.Now().Before(deadline) {
		o, err := h.Handle(context.Background(), Command{Action: ActionStatus})
		if err != nil {
			t.Fatalf("Handle(status): %v", err)
		}
		out = o
		missing := false
		for _, w := range want {
			if !strings.Contains(out, w) {
				missing = true
				break
			}
		}
		if !missing {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("status output still missing %q:\n%s", w, out)
		}
	}
}

func TestRouterHandler_Status_TransportLines(t *testing.T) {
	d := newTestDaemon(t)
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "a"), testProfile("backup", "b")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	cfg.Proxy0.Enabled = true
	cfg.Proxy0.Protocol = "http"
	cfg.WGTransport = config.WGTransportConfig{Enabled: true, Iface: "Wireguard4"}
	h := &RouterHandler{Daemon: d, Config: cfg, OptPath: t.TempDir()}

	out, err := h.Handle(context.Background(), Command{Action: ActionStatus})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"(socks5)", "(http)", // both inbounds named
		"proxy0: вкл → Proxy0/http",      // protocol is now explicit
		"wg-транспорт: вкл → Wireguard4", // second transport shown
	} {
		if !strings.Contains(out, want) {
			t.Errorf("status missing %q:\n%s", want, out)
		}
	}
}

// The TUN transport's card: shown when it's on, silent when it's off, and
// honest about what it can't see (no router in CI -> no carrier line, but
// the interface name and the daemon's own view of the inbound are there).
func TestRouterHandler_Status_TunCard(t *testing.T) {
	d := newTestDaemon(t)
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "a"), testProfile("backup", "b")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	h := &RouterHandler{Daemon: d, Config: cfg, OptPath: t.TempDir()}

	out, err := h.Handle(context.Background(), Command{Action: ActionStatus})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "tun-транспорт") {
		t.Errorf("a TUN line with the transport off:\n%s", out)
	}

	cfg.TunTransport = config.TunTransportConfig{Enabled: true}
	if out, _ = h.Handle(context.Background(), Command{Action: ActionStatus}); !strings.Contains(out, "tun-транспорт: вкл, интерфейс ещё не создан") {
		t.Errorf("enabled without an interface not reported:\n%s", out)
	}

	cfg.TunTransport.Iface = "OpkgTun3"
	out, _ = h.Handle(context.Background(), Command{Action: ActionStatus})
	for _, want := range []string{"tun-транспорт: вкл → OpkgTun3", "tun-inbound в xray: нет"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
}

// The gate's state shows on the TUN card: open says so, closed says since
// when and that traffic is going straight to the ISP.
func TestRouterHandler_Status_TunGateLine(t *testing.T) {
	d := newTestDaemon(t)
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "a"), testProfile("backup", "b")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	cfg.TunTransport = config.TunTransportConfig{Enabled: true, Iface: "OpkgTun3"}

	var dead atomic.Bool
	gate := &tungate.Gate{
		Probe: func(context.Context) error {
			if dead.Load() {
				return errors.New("таймаут")
			}
			return nil
		},
		Set: func(context.Context, bool) error { return nil },
	}
	h := &RouterHandler{Daemon: d, Config: cfg, OptPath: t.TempDir(), TunGate: gate}

	gate.Step(context.Background())
	out, _ := h.Handle(context.Background(), Command{Action: ActionStatus})
	if !strings.Contains(out, "ворота: открыты") {
		t.Errorf("open gate not shown:\n%s", out)
	}

	dead.Store(true)
	for i := 0; i < 3; i++ {
		gate.Step(context.Background())
	}
	out, _ = h.Handle(context.Background(), Command{Action: ActionStatus})
	for _, want := range []string{"ворота: ЗАКРЫТЫ", "напрямую", "таймаут"} {
		if !strings.Contains(out, want) {
			t.Errorf("closed gate: status lacks %q:\n%s", want, out)
		}
	}

	// No gate (CLI-only run): the line is simply absent.
	h.TunGate = nil
	out, _ = h.Handle(context.Background(), Command{Action: ActionStatus})
	if strings.Contains(out, "ворота") {
		t.Errorf("a gate line without a gate:\n%s", out)
	}
}

func TestRouterHandler_Doctor(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("primary", "a.example.com"), testProfile("backup", "b.example.com")}
	cfg.PrimaryIndex = 0
	cfg.BackupIndex = 1
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json"), OptPath: t.TempDir()}

	out, err := h.Handle(context.Background(), Command{Action: ActionDoctor})
	if err != nil {
		t.Fatalf("Handle(doctor): %v", err)
	}
	if !strings.Contains(out, "выбран primary") || !strings.Contains(out, "✅") {
		t.Errorf("doctor output missing pass lines:\n%s", out)
	}
	if !strings.Contains(out, "проблем:") && !strings.Contains(out, "пройдены") {
		t.Errorf("doctor output missing a trailing summary:\n%s", out)
	}
}

func TestRouterHandler_Proxy0_WithoutNdmc(t *testing.T) {
	// CI / dev machines have no ndmc: show is informational, on/off error.
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{Action: ActionProxy0Show})
	if err != nil {
		t.Fatalf("proxy0_show: %v", err)
	}
	if !strings.Contains(out, "proxy0:") {
		t.Errorf("proxy0_show output = %q", out)
	}

	if _, err := h.Handle(context.Background(), Command{Action: ActionProxy0On}); err == nil {
		t.Error("proxy0_on should error without ndmc")
	}
}

func TestRouterHandler_Proxy0Config(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "c.json")
	cfg := config.Default()
	cfg.Proxy0.Enabled = false // disabled -> the change is only saved, no ndmc needed
	h := &RouterHandler{Config: cfg, ConfigPath: cfgPath}

	// Protocol only; interface slot left as "keep".
	out, err := h.Handle(context.Background(), Command{Action: ActionProxy0Config, Args: []string{"http", ""}})
	if err != nil {
		t.Fatalf("proxy0_config http: %v", err)
	}
	if !strings.Contains(out, "http") || !strings.Contains(out, "сохранено") {
		t.Errorf("out = %q, want it to confirm http and that it was saved", out)
	}

	// Interface only; protocol kept from the previous call.
	if _, err := h.Handle(context.Background(), Command{Action: ActionProxy0Config, Args: []string{"", "Proxy2"}}); err != nil {
		t.Fatalf("proxy0_config Proxy2: %v", err)
	}
	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Proxy0.Protocol != "http" || saved.Proxy0.Interface != "Proxy2" {
		t.Errorf("saved proxy0 = %+v, want protocol http / interface Proxy2", saved.Proxy0)
	}

	// Validation: bad protocol, bad interface, and nothing-to-do.
	for _, args := range [][]string{{"ftp", ""}, {"", "eth0"}, {"", ""}} {
		if _, err := h.Handle(context.Background(), Command{Action: ActionProxy0Config, Args: args}); err == nil {
			t.Errorf("args %v: expected an error", args)
		}
	}
}

func TestRouterHandler_SetMSS(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "c.json")
	cfg := config.Default()
	cfg.Proxy0.Enabled = false // disabled -> only persisted, no iptables needed
	h := &RouterHandler{Config: cfg, ConfigPath: cfgPath}

	out, err := h.Handle(context.Background(), Command{Action: ActionSetMSS, Args: []string{"1400"}})
	if err != nil {
		t.Fatalf("set_mss 1400: %v", err)
	}
	if !strings.Contains(out, "1400") || !strings.Contains(out, "применится при включении") {
		t.Errorf("out = %q", out)
	}
	if saved, _ := config.Load(cfgPath); saved.Proxy0.MSSClamp != 1400 {
		t.Errorf("saved MSSClamp = %d, want 1400", saved.Proxy0.MSSClamp)
	}

	if _, err := h.Handle(context.Background(), Command{Action: ActionSetMSS, Args: []string{"off"}}); err != nil {
		t.Fatalf("set_mss off: %v", err)
	}
	if saved, _ := config.Load(cfgPath); saved.Proxy0.MSSClamp != -1 {
		t.Errorf("saved MSSClamp = %d, want -1", saved.Proxy0.MSSClamp)
	}

	for _, bad := range [][]string{{"9000"}, {"abc"}, {}} {
		if _, err := h.Handle(context.Background(), Command{Action: ActionSetMSS, Args: bad}); err == nil {
			t.Errorf("args %v: expected an error", bad)
		}
	}
}

func TestRouterHandler_WGTransport_WithoutNdmc(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	// show is informational and never fails.
	out, err := h.Handle(context.Background(), Command{Action: ActionWGTransportShow})
	if err != nil {
		t.Fatalf("wg_show: %v", err)
	}
	if !strings.Contains(out, "WG-транспорт") {
		t.Errorf("wg_show output = %q", out)
	}

	// Already off is harmless. Active WG requires a successful dependency check.
	if _, err := h.Handle(context.Background(), Command{Action: ActionWGTransportOn}); err == nil {
		t.Error("wg_on should error without ndmc")
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionWGTransportOff}); err != nil {
		t.Fatalf("wg_off: %v", err)
	}
	h.Config.WGTransport.Enabled = true
	for _, action := range []string{ActionWGTransportOff, "wg_off"} {
		if _, err := h.Handle(t.Context(), Command{Action: action}); err == nil || !h.Config.WGTransport.Enabled {
			t.Errorf("%s proceeded without checking the router", action)
		}
	}
}

func TestRouterHandler_TunTransport_WithoutNdmc(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	// show is informational and never fails; off by default.
	out, err := h.Handle(context.Background(), Command{Action: ActionTunTransportShow})
	if err != nil {
		t.Fatalf("tun_show: %v", err)
	}
	if !strings.Contains(out, "TUN-транспорт: выкл") {
		t.Errorf("tun_show output = %q", out)
	}

	// on needs a router, and changes nothing without one.
	_, err = h.Handle(context.Background(), Command{Action: ActionTunTransportOn})
	if err == nil || !strings.Contains(err.Error(), "ndmc") {
		t.Errorf("tun_on without ndmc: err = %v, want the no-router refusal", err)
	}
	if h.Config.TunTransport.Enabled {
		t.Error("a refused tun_on left the transport enabled")
	}

	// Refuse before releasing an interface that an active list still needs.
	h.Config.TunTransport = config.TunTransportConfig{Enabled: true, Iface: "OpkgTun0", MTU: 1400}
	h.Config.Routing.Lists = []config.RouteList{{Name: "yt", Interface: "OpkgTun0", Entries: []string{"youtube.com"}}}
	if err := h.Config.Save(h.ConfigPath); err != nil {
		t.Fatal(err)
	}
	_, err = h.Handle(context.Background(), Command{Action: ActionTunTransportOff})
	if err == nil || !strings.Contains(err.Error(), "«yt»") || !strings.Contains(err.Error(), "OpkgTun0") {
		t.Fatalf("tun_off did not protect active list: %v", err)
	}
	saved, err := config.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !saved.TunTransport.Enabled || saved.TunTransport.Iface != "OpkgTun0" || saved.TunTransport != h.Config.TunTransport {
		t.Errorf("blocked action changed TunTransport: %+v", saved.TunTransport)
	}
}

// show says what the daemon thinks about the inbound, and a transport that
// is on but whose inbound is not in the live xray is flagged.
func TestRouterHandler_TunTransport_ShowFlagsMissingInbound(t *testing.T) {
	d := newTestDaemon(t)
	cfg := config.Default()
	cfg.TunTransport = config.TunTransportConfig{Enabled: true, Iface: "OpkgTun2"}
	h := &RouterHandler{Daemon: d, Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	out, err := h.Handle(context.Background(), Command{Action: ActionTunTransportShow})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TUN-транспорт: вкл — OpkgTun2", "tun-inbound в живом xray: нет ⚠️"} {
		if !strings.Contains(out, want) {
			t.Errorf("tun_show lacks %q:\n%s", want, out)
		}
	}
}

func TestRouterHandler_AdaptiveRoute_WithoutNdmc(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	// show is informational and never fails, even when disabled.
	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
	if err != nil {
		t.Fatalf("adrt_show: %v", err)
	}
	if !strings.Contains(out, "выкл") {
		t.Errorf("adrt_show output = %q, want it to report disabled", out)
	}

	// on requires ndmc; off just flips the flag + saves.
	if _, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteOn}); err == nil {
		t.Error("adrt_on should error without ndmc")
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteOff}); err != nil {
		t.Fatalf("adrt_off: %v", err)
	}
	if saved, _ := config.Load(h.ConfigPath); saved.AdaptiveRoute.Enabled {
		t.Error("adrt_off left AdaptiveRoute.Enabled true")
	}

	// flush also requires ndmc (it touches the same ipset on/off do).
	if _, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteFlush}); err == nil {
		t.Error("adrt_flush should error without ndmc")
	}
}

func TestRouterHandler_AdaptiveRouteSetTTL(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetTTL, Args: []string{"12"}})
	if err != nil {
		t.Fatalf("adrt_ttl: %v", err)
	}
	if !strings.Contains(out, "12") {
		t.Errorf("out = %q, want it to mention the new TTL", out)
	}
	if h.Config.AdaptiveRoute.OKTTLHours != 12 {
		t.Errorf("OKTTLHours = %d, want 12", h.Config.AdaptiveRoute.OKTTLHours)
	}
	saved, err := config.Load(h.ConfigPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if saved.AdaptiveRoute.OKTTLHours != 12 {
		t.Errorf("saved OKTTLHours = %d, want 12", saved.AdaptiveRoute.OKTTLHours)
	}
}

func TestRouterHandler_AdaptiveRouteSetTTL_RejectsGarbage(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	for _, args := range [][]string{nil, {"0"}, {"-5"}, {"not-a-number"}} {
		if _, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetTTL, Args: args}); err == nil {
			t.Errorf("adrt_ttl with args=%v should have errored", args)
		}
	}
}

func TestRouterHandler_AdaptiveRouteSetBlockThreshold(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetBlockThreshold, Args: []string{"8"}})
	if err != nil {
		t.Fatalf("adrt_blockthr: %v", err)
	}
	if !strings.Contains(out, "8") {
		t.Errorf("out = %q, want it to mention the new threshold", out)
	}
	if h.Config.AdaptiveRoute.BlockThreshold != 8 {
		t.Errorf("BlockThreshold = %d, want 8", h.Config.AdaptiveRoute.BlockThreshold)
	}
	saved, err := config.Load(h.ConfigPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if saved.AdaptiveRoute.BlockThreshold != 8 {
		t.Errorf("saved BlockThreshold = %d, want 8", saved.AdaptiveRoute.BlockThreshold)
	}
}

// TestRouterHandler_AdaptiveRouteSetBlockThreshold_NegativeDisables covers
// the one real difference from adrt_ttl: a non-positive value is valid
// input here (it disables block-widening), not rejected.
func TestRouterHandler_AdaptiveRouteSetBlockThreshold_NegativeDisables(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetBlockThreshold, Args: []string{"-1"}})
	if err != nil {
		t.Fatalf("adrt_blockthr -1: %v", err)
	}
	if !strings.Contains(out, "отключено") {
		t.Errorf("out = %q, want it to say block-widening is disabled", out)
	}
	if h.Config.AdaptiveRoute.BlockThreshold != -1 {
		t.Errorf("BlockThreshold = %d, want -1", h.Config.AdaptiveRoute.BlockThreshold)
	}
}

// TestRouterHandler_AdaptiveRouteSetBlockThreshold_ZeroNormalizesToDisabled
// is the regression test for AR-08: a literal 0 saved to BlockThreshold
// is indistinguishable from "unset" to EffectiveBlockThreshold, which
// falls back to DefaultBlockThreshold for exactly that value -- so
// storing 0 verbatim would report block-widening as disabled while it
// silently kept running at the default threshold. 0 must normalize to
// -1, the value EffectiveBlockThreshold actually honors as disabled.
func TestRouterHandler_AdaptiveRouteSetBlockThreshold_ZeroNormalizesToDisabled(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetBlockThreshold, Args: []string{"0"}})
	if err != nil {
		t.Fatalf("adrt_blockthr 0: %v", err)
	}
	if !strings.Contains(out, "отключено") {
		t.Errorf("out = %q, want it to say block-widening is disabled", out)
	}
	if h.Config.AdaptiveRoute.BlockThreshold != -1 {
		t.Errorf("BlockThreshold = %d, want -1 (0 is ambiguous with unset) -- see EffectiveBlockThreshold", h.Config.AdaptiveRoute.BlockThreshold)
	}
	if got := h.Config.AdaptiveRoute.EffectiveBlockThreshold(); got > 0 {
		t.Errorf("EffectiveBlockThreshold() = %d, want non-positive -- block-widening must actually be disabled, not silently fall back to the default", got)
	}
}

func TestRouterHandler_AdaptiveRouteSetBlockThreshold_RejectsGarbage(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	for _, args := range [][]string{nil, {"not-a-number"}} {
		if _, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetBlockThreshold, Args: args}); err == nil {
			t.Errorf("adrt_blockthr with args=%v should have errored", args)
		}
	}
}

func TestRouterHandler_AdaptiveRouteSetKnownRangeWidth(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetKnownRangeWidth, Args: []string{"22"}})
	if err != nil {
		t.Fatalf("adrt_kwid: %v", err)
	}
	if !strings.Contains(out, "22") {
		t.Errorf("out = %q, want it to mention the new width", out)
	}
	if h.Config.AdaptiveRoute.KnownRangeMaxWidthBits != 22 {
		t.Errorf("KnownRangeMaxWidthBits = %d, want 22", h.Config.AdaptiveRoute.KnownRangeMaxWidthBits)
	}
	saved, err := config.Load(h.ConfigPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if saved.AdaptiveRoute.KnownRangeMaxWidthBits != 22 {
		t.Errorf("saved KnownRangeMaxWidthBits = %d, want 22", saved.AdaptiveRoute.KnownRangeMaxWidthBits)
	}
}

// TestRouterHandler_AdaptiveRouteSetKnownRangeWidth_RejectsOutOfRange
// covers the one real difference from adrt_blockthr: there's no
// meaningful "disabled" sentinel to alias 0/negative onto here (that's
// adrt_blockthr's own job) -- anything outside 1-32 is just invalid.
func TestRouterHandler_AdaptiveRouteSetKnownRangeWidth_RejectsOutOfRange(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	for _, args := range [][]string{nil, {"not-a-number"}, {"0"}, {"-1"}, {"33"}} {
		if _, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetKnownRangeWidth, Args: args}); err == nil {
			t.Errorf("adrt_kwid with args=%v should have errored", args)
		}
	}
}

func TestRouterHandler_AdaptiveRouteSetCheck(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	for _, c := range []struct {
		arg, says string
		disabled  bool
	}{{"off", "выкл", true}, {"on", "вкл", false}} {
		out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetCheck, Args: []string{c.arg}})
		if err != nil || !strings.Contains(out, c.says) {
			t.Fatalf("adrt_check %s = %q, %v", c.arg, out, err)
		}
		saved, err := config.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		if saved.AdaptiveRoute.DisableDirectCheck != c.disabled {
			t.Errorf("adrt_check %s saved DisableDirectCheck = %v", c.arg, saved.AdaptiveRoute.DisableDirectCheck)
		}
	}
	for _, args := range [][]string{nil, {"maybe"}, {"on", "off"}} {
		if _, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteSetCheck, Args: args}); err == nil {
			t.Errorf("adrt_check with args=%v should have errored", args)
		}
	}
}

func TestRouterHandler_AdaptiveRouteOn_RefusesWhenSusaninConfigured(t *testing.T) {
	orig := susaninConfiguredFn
	t.Cleanup(func() { susaninConfiguredFn = orig })
	susaninConfiguredFn = func(context.Context) bool { return true }

	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	_, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteOn})
	if err == nil {
		t.Fatal("adrt_on should refuse when susanin is configured")
	}
	if !strings.Contains(err.Error(), "susanin") {
		t.Errorf("error = %v, want it to mention susanin", err)
	}
	if h.Config.AdaptiveRoute.Enabled {
		t.Error("adrt_on must not have enabled adaptive routing")
	}
}

func TestRouterHandler_L7SNI_WithoutNdmc(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	// on requires ndmc, same as adrt_on.
	if _, err := h.Handle(context.Background(), Command{Action: ActionL7SNIOn}); err == nil {
		t.Error("l7sni_on should error without ndmc")
	}
	if h.Config.L7SNI.Enabled {
		t.Error("l7sni_on must not have enabled L7SNI without ndmc")
	}

	// off doesn't require ndmc: it only skips the best-effort iptables
	// clear, still flips the flag, saves, and (best-effort) restarts.
	if _, err := h.Handle(context.Background(), Command{Action: ActionL7SNIOff}); err != nil {
		t.Fatalf("l7sni_off: %v", err)
	}
	if saved, _ := config.Load(h.ConfigPath); saved.L7SNI.Enabled {
		t.Error("l7sni_off left L7SNI.Enabled true")
	}
}

func TestRouterHandler_AdaptiveRouteShow_IncludesL7SNIStatus(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
	if err != nil {
		t.Fatalf("adrt_show: %v", err)
	}
	if !strings.Contains(out, "L7 SNI: выкл") {
		t.Errorf("adrt_show output = %q, want it to mention L7 SNI disabled", out)
	}

	h.Config.L7SNI.Enabled = true
	out, err = h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
	if err != nil {
		t.Fatalf("adrt_show: %v", err)
	}
	if !strings.Contains(out, "L7 SNI: вкл") {
		t.Errorf("adrt_show output = %q, want it to mention L7 SNI enabled", out)
	}
}

func TestRouterHandler_AdaptiveRouteShow_IncludesBlockThreshold(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	h.Config.AdaptiveRoute.Enabled = true

	out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
	if err != nil {
		t.Fatalf("adrt_show: %v", err)
	}
	if !strings.Contains(out, "укрупнение блока от 4 адресов") {
		t.Errorf("adrt_show output = %q, want it to mention the default block threshold (4)", out)
	}
	if !strings.Contains(out, "потолок /18") {
		t.Errorf("adrt_show output = %q, want it to mention the default known-range width cap (/18)", out)
	}

	h.Config.AdaptiveRoute.KnownRangeMaxWidthBits = 24
	out, err = h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
	if err != nil {
		t.Fatalf("adrt_show: %v", err)
	}
	if !strings.Contains(out, "потолок /24") {
		t.Errorf("adrt_show output = %q, want it to mention the customized width cap (/24)", out)
	}

	h.Config.AdaptiveRoute.BlockThreshold = -1
	out, err = h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
	if err != nil {
		t.Fatalf("adrt_show: %v", err)
	}
	if !strings.Contains(out, "укрупнение блоков: выкл") {
		t.Errorf("adrt_show output = %q, want it to mention block-widening is off", out)
	}
	if strings.Contains(out, "потолок") {
		t.Errorf("adrt_show output = %q, the width cap is meaningless with widening off, should not be mentioned", out)
	}
}

func TestRouterHandler_UpdateCore(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "c.json")
	xrayBin := filepath.Join(dir, "xray")

	var gotOpts xraycore.Options
	h := &RouterHandler{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		XrayBinary: xrayBin,
		ensureCoreFn: func(_ context.Context, o xraycore.Options) (string, error) {
			gotOpts = o
			if err := os.WriteFile(o.Dest, []byte("core-"+o.Tag), 0o755); err != nil {
				return "", err
			}
			return "vendored", nil
		},
	}

	// Switch onto a specific tag -> fetched with Force, and the pin persists.
	out, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"v26.9.8"}})
	if err != nil {
		t.Fatalf("update_core v26.9.8: %v", err)
	}
	if !strings.Contains(out, "v26.9.8") {
		t.Errorf("out = %q, want it to name the new pin", out)
	}
	if gotOpts.Tag != "v26.9.8" || !gotOpts.Force || gotOpts.Prefer != "vendored" {
		t.Errorf("Ensure opts = %+v, want Tag=v26.9.8 Force=true Prefer=vendored", gotOpts)
	}
	if saved, _ := config.Load(cfgPath); saved.XrayCoreTag != "v26.9.8" {
		t.Errorf("saved XrayCoreTag = %q, want v26.9.8", saved.XrayCoreTag)
	}

	// "stable" clears the pin back to the default.
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"stable"}}); err != nil {
		t.Fatalf("update_core stable: %v", err)
	}
	if gotOpts.Tag != "" {
		t.Errorf("Ensure Tag = %q, want empty for stable", gotOpts.Tag)
	}
	if saved, _ := config.Load(cfgPath); saved.XrayCoreTag != "" {
		t.Errorf("saved XrayCoreTag = %q, want empty after stable", saved.XrayCoreTag)
	}

	// A junk tag errors, never calls Ensure, and leaves the pin as-is.
	h.Config.XrayCoreTag = "v26.9.8"
	gotOpts = xraycore.Options{}
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"nightly"}}); err == nil {
		t.Error("update_core nightly: expected an error for a malformed tag")
	}
	if gotOpts.Dest != "" {
		t.Error("Ensure was called despite a malformed tag")
	}
	if h.Config.XrayCoreTag != "v26.9.8" {
		t.Errorf("XrayCoreTag = %q, want it unchanged after a rejected tag", h.Config.XrayCoreTag)
	}
}

func TestRouterHandler_UpdateCore_DownloadFailureKeepsPin(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "c.json")
	cfg := config.Default()
	cfg.XrayCoreTag = "v1.0.0"
	h := &RouterHandler{
		Config:     cfg,
		ConfigPath: cfgPath,
		XrayBinary: filepath.Join(t.TempDir(), "xray"),
		ensureCoreFn: func(context.Context, xraycore.Options) (string, error) {
			return "", fmt.Errorf("asset not published yet")
		},
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"v2.0.0"}}); err == nil {
		t.Fatal("expected an error when the core can't be fetched")
	}
	if h.Config.XrayCoreTag != "v1.0.0" {
		t.Errorf("XrayCoreTag = %q, want the switch NOT recorded after a failed download", h.Config.XrayCoreTag)
	}
	if _, err := os.Stat(cfgPath); err == nil {
		t.Error("config.json was written despite the failed switch")
	}
}

func TestProbeSummary(t *testing.T) {
	now := time.Date(2026, 9, 6, 21, 45, 0, 0, time.UTC)
	if probeSummary(nil, now) != "" {
		t.Error("empty history should render nothing")
	}

	probes := []failover.ProbeResult{
		{At: now.Add(-3 * time.Minute), Live: true, OK: true, Latency: 150 * time.Millisecond},
		{At: now.Add(-2 * time.Minute), Live: true, OK: false, Reason: "таймаут"},
		{At: now.Add(-90 * time.Second), Live: true, OK: true, Latency: 450 * time.Millisecond},
		{At: now.Add(-60 * time.Second), Live: true, OK: false, Reason: "таймаут"},
		{At: now.Add(-30 * time.Second), Live: true, OK: false, Reason: "HTTP 503"},
	}
	got := probeSummary(probes, now)
	for _, want := range []string{"5 посл.", "2 ✅ / 3 ❌", "таймаут ×2", "HTTP 503 ×1", "300мс средн", "450мс макс"} {
		if !strings.Contains(got, want) {
			t.Errorf("probeSummary missing %q in:\n%s", want, got)
		}
	}
}

func TestCountPrimaryDrops(t *testing.T) {
	now := time.Now()
	trs := []failover.Transition{
		{At: now.Add(-90 * time.Minute), From: failover.StateActivePrimary, To: failover.StateCooldown}, // too old
		{At: now.Add(-40 * time.Minute), From: failover.StateActivePrimary, To: failover.StateCooldown},
		{At: now.Add(-30 * time.Minute), From: failover.StateCooldown, To: failover.StateActivePrimary}, // not a drop
		{At: now.Add(-20 * time.Minute), From: failover.StateActivePrimary, To: failover.StateCooldown},
		{At: now.Add(-5 * time.Minute), From: failover.StateConfirmingRecovery, To: failover.StateActiveBackup}, // rollback, not a drop
	}
	if n := countPrimaryDrops(trs, now.Add(-time.Hour)); n != 2 {
		t.Errorf("countPrimaryDrops = %d, want 2 (only ActivePrimary->Cooldown within the window)", n)
	}
}

func TestRouterHandler_Routes(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "c.json")
	h := &RouterHandler{Config: config.Default(), ConfigPath: cfgPath}
	ctx := context.Background()

	// Create a list; one private subnet is rejected, the rest accepted.
	out, err := h.Handle(ctx, Command{Action: ActionRoutesAdd, Args: []string{
		"media", "netflix.com, youtube.com\n192.168.0.0/16 1.2.3.0/24",
	}})
	if err != nil {
		t.Fatalf("routes_add: %v", err)
	}
	if !strings.Contains(out, "+3 записей") || !strings.Contains(out, "отклонено 1") {
		t.Errorf("routes_add reply = %q", out)
	}
	saved, _ := config.Load(cfgPath)
	if len(saved.Routing.Lists) != 1 || saved.Routing.Lists[0].Name != "media" {
		t.Fatalf("saved lists = %+v", saved.Routing.Lists)
	}
	if got := strings.Join(saved.Routing.Lists[0].Entries, ","); got != "1.2.3.0/24,netflix.com,youtube.com" {
		t.Errorf("entries = %q", got)
	}

	// Add to the same list (dedupe youtube.com).
	if _, err := h.Handle(ctx, Command{Action: ActionRoutesAdd, Args: []string{"media", "youtube.com disneyplus.com"}}); err != nil {
		t.Fatal(err)
	}
	if n := len(h.Config.Routing.Lists[0].Entries); n != 4 {
		t.Errorf("after re-add: %d entries, want 4 (disneyplus.com only)", n)
	}

	// Remove entries.
	if _, err := h.Handle(ctx, Command{Action: ActionRoutesDel, Args: []string{"media", "netflix.com"}}); err != nil {
		t.Fatal(err)
	}
	if slicesContains(h.Config.Routing.Lists[0].Entries, "netflix.com") {
		t.Error("netflix.com should be gone")
	}

	// Toggle off / on.
	if _, err := h.Handle(ctx, Command{Action: ActionRoutesToggle, Args: []string{"media", "off"}}); err != nil {
		t.Fatal(err)
	}
	if !h.Config.Routing.Lists[0].Disabled {
		t.Error("list should be Disabled after off")
	}

	// Point the list at a WireGuard interface.
	if _, err := h.Handle(ctx, Command{Action: ActionRoutesSetIface, Args: []string{"media", "Wireguard4"}}); err != nil {
		t.Fatalf("routes_setiface: %v", err)
	}
	if h.Config.Routing.Lists[0].Interface != "Wireguard4" {
		t.Errorf("interface = %q, want Wireguard4", h.Config.Routing.Lists[0].Interface)
	}
	for _, bad := range [][]string{{"media", "wg0"}, {"media", ""}, {"nope", "Proxy0"}} {
		if _, err := h.Handle(ctx, Command{Action: ActionRoutesSetIface, Args: bad}); err == nil {
			t.Errorf("routes_setiface %v: expected an error", bad)
		}
	}

	// List text.
	txt, _ := h.Handle(ctx, Command{Action: ActionRoutesList})
	if !strings.Contains(txt, "📁 media") || !strings.Contains(txt, "⛔") {
		t.Errorf("routes_list = %q", txt)
	}

	// Remove the whole list.
	if _, err := h.Handle(ctx, Command{Action: ActionRoutesRemoveList, Args: []string{"media"}}); err != nil {
		t.Fatal(err)
	}
	if len(h.Config.Routing.Lists) != 0 {
		t.Errorf("list not removed: %+v", h.Config.Routing.Lists)
	}

	// Bad name / missing list errors.
	if _, err := h.Handle(ctx, Command{Action: ActionRoutesAdd, Args: []string{"", "a.io"}}); err == nil {
		t.Error("empty list name should error")
	}
	if _, err := h.Handle(ctx, Command{Action: ActionRoutesDel, Args: []string{"nope", "a.io"}}); err == nil {
		t.Error("del on a missing list should error")
	}
}

func slicesContains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func TestRouterHandler_DaemonRestart(t *testing.T) {
	h := &RouterHandler{Config: config.Default()}

	if _, err := h.Handle(context.Background(), Command{Action: ActionDaemonRestart}); err == nil {
		t.Error("daemon_restart with no InitScript should error")
	}

	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the restart spawn")
	}
	h.InitScript = "/bin/true"
	out, err := h.Handle(context.Background(), Command{Action: ActionDaemonRestart})
	if err != nil {
		t.Fatalf("daemon_restart: %v", err)
	}
	if !strings.Contains(out, "перезапуск") {
		t.Errorf("daemon_restart output = %q", out)
	}
}

func TestRouterHandler_SetSlotSource(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	h := &RouterHandler{Config: cfg, ConfigPath: cfgPath}

	// A vless:// link -> primary slot.
	out, err := h.Handle(context.Background(), Command{
		Action: ActionSetPrimarySource,
		Args:   []string{"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=tcp&security=none#RU-1"},
	})
	if err != nil {
		t.Fatalf("set_primary_source (vless): %v", err)
	}
	if !strings.Contains(out, "primary ← RU-1") {
		t.Errorf("out = %q", out)
	}
	if len(cfg.Profiles) != 1 || cfg.PrimaryIndex != 0 || cfg.PrimarySource == nil {
		t.Fatalf("after primary: profiles=%d primaryIdx=%d src=%v", len(cfg.Profiles), cfg.PrimaryIndex, cfg.PrimarySource)
	}

	// A 2-profile subscription with a selector -> backup slot, distinct profile.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "vless://22222222-3333-4444-5555-666666666666@b.example.com:443?type=tcp&security=none#NL-1\n"+
			"vless://33333333-4444-5555-6666-777777777777@c.example.com:443?type=tcp&security=none#DE-1\n")
	}))
	defer backend.Close()

	out, err = h.Handle(context.Background(), Command{
		Action: ActionSetBackupSource,
		Args:   []string{backend.URL, "DE"},
	})
	if err != nil {
		t.Fatalf("set_backup_source (sub): %v", err)
	}
	if !strings.Contains(out, "backup ← DE-1") {
		t.Errorf("out = %q", out)
	}
	if len(cfg.Profiles) != 2 || cfg.BackupIndex != 1 {
		t.Fatalf("after backup: profiles=%d backupIdx=%d", len(cfg.Profiles), cfg.BackupIndex)
	}
	if cfg.PrimaryIndex == cfg.BackupIndex {
		t.Error("primary and backup ended up the same slot")
	}

	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if saved.BackupSource == nil || saved.BackupSource.Selector != "DE" {
		t.Errorf("saved BackupSource = %+v", saved.BackupSource)
	}
}

// testAWGLink is a synthetic vpn:// AmneziaWG link -- just enough fields
// for ParseAmneziaWGURI/validateAmneziaWG to accept it (real key/endpoint
// values aren't needed, this never actually connects).
const testAWGConf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32

[Peer]
PublicKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = awg.example.com:443
`

func testAWGLink() string {
	return "vpn://" + base64.RawStdEncoding.EncodeToString([]byte(testAWGConf))
}

// TestRouterHandler_SetSlotSource_WarnsWhenCoreDoesNotConfirmAWG is
// AWG-01's regression test: setting an amneziawg profile while the
// configured xray-core tag isn't in xraycore.AWGConfirmedTags must warn
// in the reply -- nothing downstream (validateAmneziaWG included) checks
// this on its own, so without this the profile would save silently and
// the operator would have no way to know their obfuscation might not
// actually be active.
func TestRouterHandler_SetSlotSource_WarnsWhenCoreDoesNotConfirmAWG(t *testing.T) {
	cfg := config.Default()
	cfg.XrayCoreTag = "v26.3.27" // pinned to the old default, whose published build is plain upstream
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{
		Action: ActionSetPrimarySource,
		Args:   []string{testAWGLink()},
	})
	if err != nil {
		t.Fatalf("set_primary_source (awg): %v", err)
	}
	if !strings.Contains(out, "не подтверждён как AmneziaWG-patched") {
		t.Errorf("out = %q, want a warning about the unconfirmed core tag", out)
	}
	// The warning must say what to switch to -- the default core carries the
	// patch -- and never end in a sentence with an empty tag.
	if want := "(" + xraycore.DefaultTag + ")"; !strings.Contains(out, want) {
		t.Errorf("out = %q, want the advice to name the default core %s", out, want)
	}
	if strings.Contains(out, "()") {
		t.Errorf("out = %q, an empty tag leaked into the advice", out)
	}
}

// TestRouterHandler_SetSlotSource_NoWarningWithConfirmedAWGCore is the
// negative case: the same profile on an AWG-confirmed core must not warn --
// the default (no pin: it carries the patch since v26.11.9) and an older
// confirmed tag a router may still be pinned to.
func TestRouterHandler_SetSlotSource_NoWarningWithConfirmedAWGCore(t *testing.T) {
	for _, tag := range []string{"", "v26.10.31"} {
		cfg := config.Default()
		cfg.XrayCoreTag = tag
		h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}

		out, err := h.Handle(context.Background(), Command{
			Action: ActionSetPrimarySource,
			Args:   []string{testAWGLink()},
		})
		if err != nil {
			t.Fatalf("set_primary_source (awg, core %q): %v", tag, err)
		}
		if strings.Contains(out, "не подтверждён") {
			t.Errorf("core %q: out = %q, want no warning -- the configured tag is AWG-confirmed", tag, out)
		}
	}
}

// TestRouterHandler_SetSlotSource_NoWarningForNonAWGProfile confirms the
// warning is specific to amneziawg profiles -- an ordinary vless profile
// must never mention AWG at all, regardless of the configured core tag.
func TestRouterHandler_SetSlotSource_NoWarningForNonAWGProfile(t *testing.T) {
	cfg := config.Default()
	cfg.XrayCoreTag = "v26.3.27" // an unconfirmed core, where an AWG profile WOULD warn
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	out, err := h.Handle(context.Background(), Command{
		Action: ActionSetPrimarySource,
		Args:   []string{"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=tcp&security=none#RU-1"},
	})
	if err != nil {
		t.Fatalf("set_primary_source (vless): %v", err)
	}
	if strings.Contains(out, "AmneziaWG") {
		t.Errorf("out = %q, want no AWG-related warning for a non-AWG profile", out)
	}
}

// TestRouterHandler_SubRefresh_RefetchesSlotSources is the regression
// test for a live incident: a slot fed by its own PrimarySource/
// BackupSource is deliberately left alone by a shared-subscription
// refresh, but there was no other way to re-fetch it -- so a provider's
// node changes (and the xhttp_extra parsing added in v0.12.0) never
// landed without re-pasting the URL by hand. sub_refresh now re-resolves
// each independent slot source too.
func TestRouterHandler_SubRefresh_RefetchesSlotSources(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	// The source starts serving a link WITHOUT the xhttp extra blob...
	extra := ""
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "vless://11111111-2222-3333-4444-555555555555@a.example:443?type=xhttp&security=none&mode=auto%s#RU-1\n", extra)
	}))
	defer backend.Close()

	cfg := config.Default()
	h := &RouterHandler{Config: cfg, ConfigPath: cfgPath}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSetPrimarySource, Args: []string{backend.URL}}); err != nil {
		t.Fatalf("set_primary_source: %v", err)
	}
	if len(cfg.Profiles[0].XHTTPExtra) != 0 {
		t.Fatal("precondition: profile should have no extra yet")
	}

	// ...then the provider adds it. A refresh must pick it up.
	extra = "&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%7D%7D"
	out, err := h.Handle(context.Background(), Command{Action: ActionSubRefresh})
	if err != nil {
		t.Fatalf("sub_refresh: %v", err)
	}
	if !strings.Contains(out, "источник (основной) ← RU-1") {
		t.Errorf("out = %q", out)
	}
	if len(cfg.Profiles) != 1 || len(cfg.Profiles[0].XHTTPExtra) == 0 {
		t.Errorf("slot source not re-fetched: profiles=%d extra=%q", len(cfg.Profiles), cfg.Profiles[0].XHTTPExtra)
	}
	if cfg.PrimaryIndex != 0 {
		t.Errorf("PrimaryIndex = %d, want 0", cfg.PrimaryIndex)
	}
}

// TestRouterHandler_SetSlotSource_NeverMirrorsIntoEmptyOtherSlot is the
// regression test for a live incident: primary had gone unset (an
// unrelated subscription refresh couldn't re-match it), and setting
// backup's source afterward silently mirrored that same profile into
// primary too -- "so the daemon can run" -- leaving primary and backup
// on the identical profile with no real redundancy, discovered only
// later via the bot's own "primary и backup — один профиль" warning.
// Setting one slot must only ever warn about an empty other slot, never
// fill it in. Covers both directions.
func TestRouterHandler_SetSlotSource_NeverMirrorsIntoEmptyOtherSlot(t *testing.T) {
	t.Run("primary set while backup empty", func(t *testing.T) {
		cfg := config.Default() // PrimaryIndex/BackupIndex both -1
		h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "config.json")}

		out, err := h.Handle(context.Background(), Command{
			Action: ActionSetPrimarySource,
			Args:   []string{"vless://11111111-2222-3333-4444-555555555555@a.example:443?type=tcp&security=none#RU-1"},
		})
		if err != nil {
			t.Fatalf("set_primary_source: %v", err)
		}
		if cfg.PrimaryIndex != 0 {
			t.Errorf("PrimaryIndex = %d, want 0", cfg.PrimaryIndex)
		}
		if cfg.BackupIndex != -1 {
			t.Errorf("BackupIndex = %d, want -1 (setting primary must never fill in backup)", cfg.BackupIndex)
		}
		if !strings.Contains(out, "backup не задан") {
			t.Errorf("out = %q, want a note that backup still needs its own source", out)
		}
	})

	t.Run("backup set while primary empty", func(t *testing.T) {
		cfg := config.Default() // PrimaryIndex/BackupIndex both -1
		h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "config.json")}

		out, err := h.Handle(context.Background(), Command{
			Action: ActionSetBackupSource,
			Args:   []string{"vless://11111111-2222-3333-4444-555555555555@a.example:443?type=tcp&security=none#RU-1"},
		})
		if err != nil {
			t.Fatalf("set_backup_source: %v", err)
		}
		if cfg.BackupIndex != 0 {
			t.Errorf("BackupIndex = %d, want 0", cfg.BackupIndex)
		}
		if cfg.PrimaryIndex != -1 {
			t.Errorf("PrimaryIndex = %d, want -1 (setting backup must never fill in primary)", cfg.PrimaryIndex)
		}
		if !strings.Contains(out, "primary не задан") {
			t.Errorf("out = %q, want a note that primary still needs its own source", out)
		}
	})
}

func TestRouterHandler_RebindRestartsIdleDaemon(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH")
	}
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("p", "a"), testProfile("b", "b")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	// A daemon that was never Run(): Snapshot reports not-running, so
	// rebindXray takes the idle-restart branch.
	d := failover.NewDaemon(failover.Paths{}, cfg)
	h := &RouterHandler{Daemon: d, Config: cfg, InitScript: "/bin/true"}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	h.rebindXray(ctx) // must return promptly (spawns detached restart), not hang
}

// TestRouterHandler_RebindRestartsIdleDaemon_SingleProfile is the
// regression test for a real bug (2026-09-15): rebindXray's idle-daemon
// fallback required Primary()&&Backup(), so a single-profile router (no
// backup -- a normal, supported setup, see Daemon.Run's own "no backup
// -- supervising primary" branch) whose Daemon hadn't yet reached its
// command-serving loop (the narrow window right at daemon startup) got
// neither a live reload nor a fallback restart: rebindXray did nothing
// at all, silently. A bot-triggered adaptiveRouteOn racing that window
// looked like it worked ("адаптивная маршрутизация включена") while
// xray itself never actually picked up the change -- fixed until the
// user happened to restart the daemon some other way. Same lesson as
// #167's ReloadConfig fix, different call site.
func TestRouterHandler_RebindRestartsIdleDaemon_SingleProfile(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH")
	}
	cfg := config.Default()
	cfg.Profiles = []config.Profile{testProfile("p", "a")}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, -1 // single profile, no backup
	d := failover.NewDaemon(failover.Paths{}, cfg)
	h := &RouterHandler{Daemon: d, Config: cfg, InitScript: "/bin/true"}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if !h.rebindXray(ctx) {
		t.Error("rebindXray should fall back to a detached restart for a single-profile router too, not just primary+backup")
	}
}

func TestRouterHandler_Rebind_NoDaemonReportsFalse(t *testing.T) {
	h := &RouterHandler{Config: config.Default()}
	if h.rebindXray(context.Background()) {
		t.Error("rebindXray with no Daemon should report false, not claim success")
	}
}

func TestRouterHandler_ScrubsSlotSourceURLs(t *testing.T) {
	cfg := config.Default()
	cfg.PrimarySource = &config.SlotSource{URL: "https://p.example/sub/PRIMTOKEN"}
	cfg.BackupSource = &config.SlotSource{URL: "https://b.example/sub/BAKTOKEN"}
	h := &RouterHandler{Config: cfg}

	got := h.scrubSecrets("primary from https://p.example/sub/PRIMTOKEN and backup from https://b.example/sub/BAKTOKEN")
	if strings.Contains(got, "PRIMTOKEN") || strings.Contains(got, "BAKTOKEN") {
		t.Errorf("slot source URLs leaked: %q", got)
	}
}

func TestRouterHandler_FailoverShow(t *testing.T) {
	h := &RouterHandler{Config: config.Default()}
	out, err := h.Handle(context.Background(), Command{Action: ActionFailoverShow})
	if err != nil {
		t.Fatalf("failover_show: %v", err)
	}
	if !strings.Contains(out, "failures_required: 3") {
		t.Errorf("out = %q", out)
	}
}

func TestRouterHandler_FailoverSet(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	h := &RouterHandler{Config: cfg, ConfigPath: cfgPath}

	if _, err := exec.LookPath("sh"); err == nil {
		h.InitScript = "/bin/true"
	}

	out, err := h.Handle(context.Background(), Command{
		Action: ActionFailoverSet,
		Args:   []string{"failures_required", "6"},
	})
	if err != nil {
		t.Fatalf("failover_set: %v", err)
	}
	if !strings.Contains(out, "failures_required = 6") {
		t.Errorf("out = %q", out)
	}

	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if saved.Failover.FailuresRequired != 6 {
		t.Errorf("saved FailuresRequired = %d, want 6", saved.Failover.FailuresRequired)
	}
}

func TestRouterHandler_FailoverSet_RejectsBadValue(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	if _, err := h.Handle(context.Background(), Command{
		Action: ActionFailoverSet,
		Args:   []string{"failures_required", "0"},
	}); err == nil {
		t.Error("expected an error for a non-positive failures_required")
	}
}

func TestRouterHandler_WatchdogShow_NotConfigured(t *testing.T) {
	h := &RouterHandler{Config: config.Default()} // CronFile empty
	if _, err := h.Handle(context.Background(), Command{Action: ActionWatchdogShow}); err == nil {
		t.Error("expected an error when CronFile isn't wired for this agent")
	}
}

func TestRouterHandler_WatchdogShow(t *testing.T) {
	h := &RouterHandler{
		Config:     config.Default(),
		CronFile:   filepath.Join(t.TempDir(), "cron", "root"),
		InitScript: "/opt/etc/init.d/S99keenetic-xray",
	}
	out, err := h.Handle(context.Background(), Command{Action: ActionWatchdogShow})
	if err != nil {
		t.Fatalf("watchdog_show: %v", err)
	}
	if !strings.Contains(out, "вотчдог: false") {
		t.Errorf("out = %q, want it to report the entry as not yet present", out)
	}
	if !strings.Contains(out, "cron:") {
		t.Errorf("out = %q, want it to also report cron daemon status", out)
	}
}

// TestRouterHandler_WatchdogEnable_FailsCleanlyWithoutRealCron mirrors
// the CLI-level test: this test environment has no real Entware cron or
// opkg, so EnsureCron cannot succeed, and enable must fail rather than
// pretend it worked -- critically, without writing the cron entry
// first, since a written-but-inert entry is exactly the silent-failure
// mode this feature exists to avoid.
func TestRouterHandler_WatchdogEnable_FailsCleanlyWithoutRealCron(t *testing.T) {
	dir := t.TempDir()
	cronFile := filepath.Join(dir, "cron", "root")
	scriptPath := filepath.Join(dir, "watchdog.sh")
	h := &RouterHandler{
		Config:         config.Default(),
		CronFile:       cronFile,
		WatchdogScript: scriptPath,
		InitScript:     "/opt/etc/init.d/S99keenetic-xray",
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionWatchdogEnable}); err == nil {
		t.Fatal("expected an error: no real cron/opkg is available in this environment")
	}
	if _, err := os.Stat(cronFile); !os.IsNotExist(err) {
		t.Errorf("cron file should not have been written when EnsureCron failed first, stat err = %v", err)
	}
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Errorf("script should not have been written when EnsureCron failed first, stat err = %v", err)
	}
}

func TestRouterHandler_WatchdogDisable(t *testing.T) {
	dir := t.TempDir()
	cronFile := filepath.Join(dir, "cron", "root")
	scriptPath := filepath.Join(dir, "watchdog.sh")
	if err := os.MkdirAll(filepath.Dir(cronFile), 0o755); err != nil {
		t.Fatal(err)
	}
	seed := "0 3 * * * /opt/bin/some-other-job # unrelated-marker\n" +
		"*/2 * * * * " + scriptPath + " # keenetic-xray-watchdog\n"
	if err := os.WriteFile(cronFile, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &RouterHandler{
		Config:         config.Default(),
		CronFile:       cronFile,
		WatchdogScript: scriptPath,
		InitScript:     "/opt/etc/init.d/S99keenetic-xray",
	}

	out, err := h.Handle(context.Background(), Command{Action: ActionWatchdogDisable})
	if err != nil {
		t.Fatalf("watchdog_disable: %v", err)
	}
	if !strings.Contains(out, "выключен") {
		t.Errorf("out = %q", out)
	}
	data, err := os.ReadFile(cronFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "keenetic-xray-watchdog") {
		t.Errorf("cron file = %q, want the watchdog entry gone", data)
	}
	if !strings.Contains(string(data), "unrelated-marker") {
		t.Errorf("cron file = %q, want the unrelated entry preserved", data)
	}
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Errorf("script should be removed on disable, stat err = %v", err)
	}
}

func TestRouterHandler_WatchdogLog_EmptyWhenNoFile(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), WatchdogLog: filepath.Join(t.TempDir(), "watchdog.log")}
	out, err := h.Handle(context.Background(), Command{Action: ActionWatchdogLog})
	if err != nil {
		t.Fatalf("watchdog_log: %v", err)
	}
	if out != "перезапусков не зафиксировано" {
		t.Errorf("out = %q, want the no-restarts message for a missing file", out)
	}
}

func TestRouterHandler_WatchdogLog_ReturnsContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.log")
	if err := os.WriteFile(path, []byte("2026-09-05 09:04:00 restarting -- status check failed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &RouterHandler{Config: config.Default(), WatchdogLog: path}
	out, err := h.Handle(context.Background(), Command{Action: ActionWatchdogLog})
	if err != nil {
		t.Fatalf("watchdog_log: %v", err)
	}
	if !strings.Contains(out, "2026-09-05 09:04:00") {
		t.Errorf("out = %q, want the seeded line", out)
	}
}

func TestRouterHandler_DaemonLog(t *testing.T) {
	// Not configured -> error.
	h0 := &RouterHandler{Config: config.Default()}
	if _, err := h0.Handle(context.Background(), Command{Action: ActionDaemonLog}); err == nil {
		t.Error("daemon_log without DaemonLog set should error")
	}

	// Missing file -> "лог пуст".
	path := filepath.Join(t.TempDir(), "daemon.log")
	h := &RouterHandler{Config: config.Default(), DaemonLog: path}
	if out, err := h.Handle(context.Background(), Command{Action: ActionDaemonLog}); err != nil || out != "лог пуст" {
		t.Errorf("missing file: out=%q err=%v", out, err)
	}

	// Tail respects the line-count arg.
	var buf strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&buf, "line %d\n", i)
	}
	if err := os.WriteFile(path, []byte(buf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := h.Handle(context.Background(), Command{Action: ActionDaemonLog, Args: []string{"3"}})
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(out, "\n"); len(lines) != 3 || lines[2] != "line 49" {
		t.Errorf("daemon_log 3 = %q", out)
	}
}

func TestRouterHandler_SetPorts(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	h := &RouterHandler{Config: cfg, ConfigPath: cfgPath}

	out, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{"1090", "1091"}})
	if err != nil {
		t.Fatalf("set_ports: %v", err)
	}
	if !strings.Contains(out, "SOCKS: 1090") || !strings.Contains(out, "HTTP: 1091") {
		t.Errorf("out = %q", out)
	}
	if cfg.Failover.SOCKSPort != 1090 || cfg.Failover.HTTPPort != 1091 {
		t.Errorf("SOCKSPort/HTTPPort = %d/%d, want 1090/1091", cfg.Failover.SOCKSPort, cfg.Failover.HTTPPort)
	}

	saved, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if saved.Failover.SOCKSPort != 1090 || saved.Failover.HTTPPort != 1091 {
		t.Errorf("saved SOCKSPort/HTTPPort = %d/%d, want 1090/1091", saved.Failover.SOCKSPort, saved.Failover.HTTPPort)
	}
}

func TestRouterHandler_SetPorts_RejectsSamePort(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{"1090", "1090"}}); err == nil {
		t.Error("expected an error when SOCKS and HTTP ports are the same")
	}
}

func TestRouterHandler_SetPorts_RejectsOutOfRange(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	cases := [][2]string{{"0", "1091"}, {"70000", "1091"}, {"abc", "1091"}}
	for _, c := range cases {
		if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{c[0], c[1]}}); err == nil {
			t.Errorf("socks=%q: expected an error", c[0])
		}
	}
}

// TestRouterHandler_SetPorts_RejectsConflictWithNaiveSidecar is the
// end-to-end regression test for CFG-02: setPorts used to only check
// the 1-65535 range and SOCKS != HTTP, with no idea a chosen port could
// land on one of this project's own other fixed listeners (here, the
// naive production sidecar at the default pretest_port+2 = 11082).
func TestRouterHandler_SetPorts_RejectsConflictWithNaiveSidecar(t *testing.T) {
	cfg := config.Default()
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	naiveSidecarPort := strconv.Itoa(cfg.Failover.PretestPort + 2)
	if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{"1090", naiveSidecarPort}}); err == nil {
		t.Errorf("expected an error for http_port=%s colliding with the naive production sidecar", naiveSidecarPort)
	}
}

// TestRouterHandler_SetPorts_RollsBackConfigOnRejection makes sure a
// rejected change doesn't leave h.Config -- the same shared pointer the
// running daemon reads (CFG-01) -- holding the rejected values in memory
// just because they were assigned before Save's own validation ran.
func TestRouterHandler_SetPorts_RollsBackConfigOnRejection(t *testing.T) {
	cfg := config.Default()
	origSOCKS, origHTTP := cfg.Failover.SOCKSPort, cfg.Failover.HTTPPort
	h := &RouterHandler{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "c.json")}

	naiveSidecarPort := strconv.Itoa(cfg.Failover.PretestPort + 2)
	if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{"1090", naiveSidecarPort}}); err == nil {
		t.Fatal("expected the conflicting port change to be rejected")
	}
	if cfg.Failover.SOCKSPort != origSOCKS || cfg.Failover.HTTPPort != origHTTP {
		t.Errorf("Config after a rejected change = %d/%d, want the original %d/%d restored",
			cfg.Failover.SOCKSPort, cfg.Failover.HTTPPort, origSOCKS, origHTTP)
	}
}

func TestRouterHandler_SetPorts_RejectsWrongArgCount(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSetPorts, Args: []string{"1090"}}); err == nil {
		t.Error("expected an error for a single argument")
	}
}

func TestRouterHandler_SelfUpdate(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	// SelfUpdateMarker set: the marker write is best-effort (needs opkg to
	// detect the arch) and must never block the update -- the base
	// message is always returned, with at most a parenthetical note.
	h := &RouterHandler{
		Config:           config.Default(),
		InstallURL:       "file:///dev/null",
		SelfUpdateMarker: filepath.Join(t.TempDir(), "self-update.json"),
	}
	out, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate})
	if err != nil {
		t.Fatalf("self_update: %v", err)
	}
	if !strings.HasPrefix(out, "обновление агента запущено") {
		t.Errorf("self_update output = %q", out)
	}
}

func TestRouterHandler_SelfUpdate_LogsSuccess(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	// A real HTTP server, not file:///dev/null -- curl's handling of
	// file:// URLs turned out to be platform-dependent (fails on this
	// Windows box, works on Linux), and the router's own curl always
	// fetches over http(s) anyway, never file://.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // empty body -> downloaded script is empty -> sh no-ops, exit 0
	}))
	t.Cleanup(srv.Close)

	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:     config.Default(),
		InstallURL: srv.URL,
		Logf:       func(format string, a ...any) { logged <- fmt.Sprintf(format, a...) },
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil {
		t.Fatalf("self_update: %v", err)
	}
	select {
	case line := <-logged:
		if !strings.Contains(line, "install.sh finished") {
			t.Errorf("logged line = %q, want it to say the run finished", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Logf was never called for a successful run")
	}
}

func TestRouterHandler_SelfUpdate_LogsFailure(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	// Port 1 on loopback: nothing listens there, so curl itself fails
	// (connection refused) before sh ever runs. With the old `curl | sh`
	// pipe and no pipefail, this exact case exited 0 (the second `sh` got
	// empty stdin and "succeeded" doing nothing) -- silently, indefinitely.
	// The download-then-run rewrite is what makes curl's own failure
	// reach c.Wait() at all.
	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:     config.Default(),
		InstallURL: "http://127.0.0.1:1/definitely-not-listening",
		Logf:       func(format string, a ...any) { logged <- fmt.Sprintf(format, a...) },
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil {
		t.Fatalf("self_update: %v", err)
	}
	select {
	case line := <-logged:
		if !strings.Contains(line, "failed") {
			t.Errorf("logged line = %q, want it to report the failure", line)
		}
	case <-time.After(20 * time.Second): // every step of selfUpdateFetch's ladder fails first
		t.Fatal("Logf was never called for a failed run -- the exact silent-failure bug this fix addresses")
	}
}

// TestRouterHandler_SelfUpdate_WritesRealLogFile is the regression test
// for the actual root cause behind "жмёшь Обновить агент и всё умирает"
// (2026-09-20 audit): the detached run's stdout/stderr used to go to an
// in-process bytes.Buffer, which needs a pipe + a copy goroutine *in this
// process* -- once packaging/ipk/prerm kills this exact process mid-update
// (it's the same "keenetic-xray daemon" prerm stops), that pipe's read
// end closes and the next write anywhere in the chain gets SIGPIPE,
// aborting the update before postinst ever restarts the daemon. A real
// file's fd stays valid regardless of this process's fate. This test
// checks the file actually receives the child's output, not just that
// the field plumbing compiles.
func TestRouterHandler_SelfUpdate_WritesRealLogFile(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "echo SELFUPDATE_TEST_MARKER\n")
	}))
	t.Cleanup(srv.Close)

	logPath := filepath.Join(t.TempDir(), "self-update.log")
	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:        config.Default(),
		InstallURL:    srv.URL,
		SelfUpdateLog: logPath,
		Logf:          func(format string, a ...any) { logged <- fmt.Sprintf(format, a...) },
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil {
		t.Fatalf("self_update: %v", err)
	}
	select {
	case <-logged:
	case <-time.After(5 * time.Second):
		t.Fatal("Logf was never called")
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("reading self-update log: %v", err)
	}
	if !strings.Contains(string(b), "SELFUPDATE_TEST_MARKER") {
		t.Errorf("log file content = %q, want it to contain the downloaded script's own output", string(b))
	}
}

// TestRouterHandler_SelfUpdate_LockBlocksConcurrentRun covers the
// double-click case: a second selfUpdate while one is already in flight
// must not race it (two overlapping opkg installs).
func TestRouterHandler_SelfUpdate_LockBlocksConcurrentRun(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	lock := filepath.Join(t.TempDir(), "self-update.lock")
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h := &RouterHandler{
		Config:         config.Default(),
		InstallURL:     "http://127.0.0.1:1/definitely-not-listening",
		SelfUpdateLock: lock,
	}
	_, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate})
	if err == nil || !strings.Contains(err.Error(), "уже выполняется") {
		t.Fatalf("expected a busy error mentioning уже выполняется, got %v", err)
	}
}

// TestRouterHandler_SelfUpdate_StaleLockDoesNotBlock covers the
// self-healing half: a lock left over from a run that never reached its
// own cleanup (crashed outright, power loss) must age out on its own
// rather than wedging every future update attempt.
func TestRouterHandler_SelfUpdate_StaleLockDoesNotBlock(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	lock := filepath.Join(t.TempDir(), "self-update.lock")
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().Add(-selfUpdateOverallTimeout - time.Minute)
	if err := os.Chtimes(lock, stale, stale); err != nil {
		t.Fatal(err)
	}
	h := &RouterHandler{
		Config:         config.Default(),
		InstallURL:     srv.URL,
		SelfUpdateLock: lock,
	}
	out, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate})
	if err != nil {
		t.Fatalf("a stale lock should not block a new run: %v", err)
	}
	if !strings.HasPrefix(out, "обновление агента запущено") {
		t.Errorf("self_update output = %q", out)
	}
}

// TestRouterHandler_SelfUpdate_LockClearedOnCompletion checks the
// detached chain itself clears the lock (not this Go process after
// c.Wait(), which -- per this whole fix -- can't be relied on to still
// be around).
func TestRouterHandler_SelfUpdate_LockClearedOnCompletion(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	lock := filepath.Join(t.TempDir(), "self-update.lock")
	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:         config.Default(),
		InstallURL:     srv.URL,
		SelfUpdateLock: lock,
		Logf:           func(format string, a ...any) { logged <- fmt.Sprintf(format, a...) },
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil {
		t.Fatalf("self_update: %v", err)
	}
	select {
	case <-logged:
	case <-time.After(5 * time.Second):
		t.Fatal("Logf was never called")
	}
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Errorf("lock file should be gone after a completed run, stat err = %v", err)
	}
}

// TestRouterHandler_SelfUpdate_FailedStartLeavesNoLock is R-3: when the
// update chain can't even be started (here: no sh on PATH), the lock
// must not stay behind -- it used to turn every retry away for
// selfUpdateOverallTimeout. A rollback marker this run didn't write (no
// opkg here to detect the arch, so it can't) is an earlier update's
// rollback point and stays.
func TestRouterHandler_SelfUpdate_FailedStartLeavesNoLock(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "self-update.lock")
	marker := filepath.Join(dir, "self-update.json")
	if err := os.WriteFile(marker, []byte(`{"prev_version":"0.32.0","ipk_url":"https://example.invalid/old.ipk"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &RouterHandler{
		Config:           config.Default(),
		InstallURL:       "http://127.0.0.1:1/definitely-not-listening",
		SelfUpdateLock:   lock,
		SelfUpdateMarker: marker,
	}
	t.Setenv("PATH", t.TempDir()) // no sh to start, no opkg either
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err == nil {
		t.Fatal("self_update without sh succeeded, want a start error")
	}
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Errorf("lock left behind after a failed start (stat err = %v)", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("an earlier update's rollback marker was removed: %v", err)
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil && strings.Contains(err.Error(), "уже выполняется") {
		t.Error("a retry right after a failed start was turned away as already running")
	}
}

func TestRouterHandler_SelfUpdate_FailureAlsoPushesEvent(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to exercise the update spawn")
	}
	// Logf alone means the operator has to remember to go check the log;
	// SelfUpdateEvents is what actually reaches the chat, the same way
	// watchPostUpdate's post-restart confirmation/rollback already does.
	// This is the fix for "жмёшь Обновить агент и тишина" when the
	// failure happens before any restart is ever attempted (e.g. a
	// stalled WAN connection, now bounded by a timeout rather than
	// hanging forever -- see the curl flags in selfUpdate).
	events := make(chan Event, 1)
	h := &RouterHandler{
		Config:           config.Default(),
		InstallURL:       "http://127.0.0.1:1/definitely-not-listening",
		Logf:             func(string, ...any) {},
		SelfUpdateEvents: events,
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil {
		t.Fatalf("self_update: %v", err)
	}
	select {
	case ev := <-events:
		if ev.Kind != "self_update" {
			t.Errorf("event Kind = %q, want self_update", ev.Kind)
		}
		if !strings.Contains(ev.Text, "не удалось") {
			t.Errorf("event Text = %q, want it to say the update failed", ev.Text)
		}
	case <-time.After(20 * time.Second): // every step of selfUpdateFetch's ladder fails first
		t.Fatal("SelfUpdateEvents never received an event for a failed run")
	}
}

func TestRouterHandler_SwitchTo(t *testing.T) {
	d := newTestDaemon(t)
	h := &RouterHandler{Daemon: d, Config: config.Default()}

	out, err := h.Handle(context.Background(), Command{Action: ActionSwitchBackup})
	if err != nil {
		t.Fatalf("Handle(switch_backup): %v", err)
	}
	if !strings.Contains(out, "backup") {
		t.Errorf("out = %q, want it to mention backup", out)
	}

	state, ran := d.State(context.Background())
	if !ran || state != failover.StateActiveBackup {
		t.Errorf("state = %v (ran=%v), want StateActiveBackup", state, ran)
	}
}

func TestRouterHandler_Diag(t *testing.T) {
	origExe, origRun := selfExe, runSelf
	selfExe = func() (string, error) { return "/opt/sbin/keenetic-xray", nil }
	runSelf = func(_ context.Context, exe string, args ...string) ([]byte, error) {
		if exe != "/opt/sbin/keenetic-xray" || len(args) != 1 || args[0] != "diag" {
			t.Fatalf("runSelf called with %q %v", exe, args)
		}
		return []byte("==== keenetic-xray diag ====\nagent: test\n==== end ===="), nil
	}
	t.Cleanup(func() { selfExe, runSelf = origExe, origRun })

	h := &RouterHandler{Config: config.Default()}
	out, err := h.Handle(context.Background(), Command{Action: ActionDiag})
	if err != nil {
		t.Fatalf("diag: %v", err)
	}
	if !strings.Contains(out, "keenetic-xray diag") || !strings.Contains(out, "end") {
		t.Errorf("diag passthrough = %q", out)
	}
}

// TestSelfUpdateFetch_Ladder: the chain downloads install.sh as is, then
// over IPv4 with a small TLS ClientHello, then through the router's own
// tunnel -- and hands install.sh that tunnel for its own fetches. With no
// local proxy, the tunnel step and the env are left out.
func TestSelfUpdateFetch_Ladder(t *testing.T) {
	fetch, env := selfUpdateFetch("https://example.invalid/install.sh", "/tmp/x.sh", config.Default().Failover.LocalProxy(), "")
	for _, want := range []string{
		"curl -fsSL --connect-timeout 10 --max-time 60 https://example.invalid/install.sh -o /tmp/x.sh",
		"-4 --curves X25519 https://example.invalid/install.sh",
		"--proxy socks5h://127.0.0.1:1080 https://example.invalid/install.sh",
	} {
		if !strings.Contains(fetch, want) {
			t.Errorf("fetch missing %q:\n%s", want, fetch)
		}
	}
	if strings.Count(fetch, " || ") != 2 || !strings.HasPrefix(fetch, "{ ") || !strings.HasSuffix(fetch, "; }") {
		t.Errorf("fetch is not a braced three-step || list:\n%s", fetch)
	}
	if env != "KEENETIC_XRAY_FETCH_PROXY=socks5h://127.0.0.1:1080 " {
		t.Errorf("env = %q", env)
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		if out, err := exec.Command(sh, "-n", "-c", fetch+" && "+env+"sh /tmp/x.sh").CombinedOutput(); err != nil {
			t.Errorf("not valid sh: %v\n%s", err, out)
		}
	}

	f := config.Default().Failover
	f.SOCKSDisabled = true
	fetch, env = selfUpdateFetch("https://example.invalid/install.sh", "/tmp/x.sh", f.LocalProxy(), "")
	if !strings.Contains(fetch, "--proxy http://127.0.0.1:1081 ") || strings.Contains(fetch, "socks5") || env != "KEENETIC_XRAY_FETCH_PROXY=http://127.0.0.1:1081 " {
		t.Errorf("HTTP-only: fetch %q, env %q", fetch, env)
	}
	fetch, env = selfUpdateFetch("https://example.invalid/install.sh", "/tmp/x.sh", nil, "")
	if strings.Contains(fetch, "--proxy") || env != "" || strings.Count(fetch, " || ") != 1 {
		t.Errorf("without a proxy: fetch %q, env %q", fetch, env)
	}
}

// A router without curl (its owner may remove it, for 3 MB of flash) still has to
// be able to update: the program downloads install.sh itself.
func TestRouterHandler_SelfUpdate_WithoutCurl(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	dir := t.TempDir()
	// the stand-in for this program: "downloads" an install.sh, and says what it was asked
	self := filepath.Join(dir, "keenetic-xray")
	fake := "#!/bin/sh\necho \"asked: $1 $2 $3\"\necho 'echo installed' > \"$5\"\n"
	if err := os.WriteFile(self, []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	// nothing but what the chain itself needs is on PATH
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "sleep", "rm", "mkdir"} {
		p, err := exec.LookPath(tool)
		if err != nil || os.Symlink(p, filepath.Join(bin, tool)) != nil {
			t.Skip("cannot build a PATH without curl here:", tool, err)
		}
	}
	t.Setenv("PATH", bin)
	origExe := selfExe
	selfExe = func() (string, error) { return self, nil }
	t.Cleanup(func() { selfExe = origExe })

	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:        config.Default(),
		InstallURL:    "https://example.invalid/install.sh",
		SelfUpdateLog: filepath.Join(dir, "self-update.log"),
		Logf:          func(f string, a ...any) { logged <- fmt.Sprintf(f, a...) },
	}
	if _, err := h.selfUpdate(context.Background()); err != nil {
		t.Fatal(err, sh)
	}
	select {
	case got := <-logged:
		for _, want := range []string{"install.sh finished", "asked: internal fetch https://example.invalid/install.sh", "installed"} {
			if !strings.Contains(got, want) {
				t.Errorf("the update did not get to %q:\n%s", want, got)
			}
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the update never ended")
	}
}

// ---- core flavor (lite / full) ---------------------------------------------

func updateCoreHandler(t *testing.T, src string) (h *RouterHandler, got *xraycore.Options, cfgPath string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath = filepath.Join(dir, "c.json")
	got = &xraycore.Options{}
	h = &RouterHandler{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		XrayBinary: filepath.Join(dir, "xray"),
		ensureCoreFn: func(_ context.Context, o xraycore.Options) (string, error) {
			*got = o
			return src, nil
		},
	}
	return h, got, cfgPath
}

func TestRouterHandler_UpdateCore_AFlavorWordSwitchesWithoutForcing(t *testing.T) {
	h, got, cfgPath := updateCoreHandler(t, "vendored")
	out, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"lite"}})
	if err != nil {
		t.Fatalf("update_core lite: %v", err)
	}
	if got.Flavor != xraycore.FlavorLite || got.Force || got.Prefer != "vendored" || got.Tag != "" {
		t.Errorf("Ensure opts = %+v, want Flavor=lite Force=false Prefer=vendored Tag=\"\"", *got)
	}
	if !strings.Contains(out, "облегчённое") {
		t.Errorf("out = %q, want the flavor named", out)
	}
	if saved, _ := config.Load(cfgPath); saved.XrayCoreFlavor != "lite" {
		t.Errorf("saved XrayCoreFlavor = %q, want lite", saved.XrayCoreFlavor)
	}
}

func TestRouterHandler_UpdateCore_ATagAlwaysForcesEvenWithAFlavor(t *testing.T) {
	h, got, cfgPath := updateCoreHandler(t, "vendored")
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"v26.9.8", "lite"}}); err != nil {
		t.Fatal(err)
	}
	if got.Tag != "v26.9.8" || got.Flavor != "lite" || !got.Force {
		t.Errorf("Ensure opts = %+v, want Tag=v26.9.8 Flavor=lite Force=true", *got)
	}
	saved, _ := config.Load(cfgPath)
	if saved.XrayCoreTag != "v26.9.8" || saved.XrayCoreFlavor != "lite" {
		t.Errorf("saved tag %q flavor %q, want v26.9.8 and lite", saved.XrayCoreTag, saved.XrayCoreFlavor)
	}
	// the order of the words does not matter
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"full", "stable"}}); err != nil {
		t.Fatal(err)
	}
	if got.Tag != "" || got.Flavor != "full" || !got.Force {
		t.Errorf("Ensure opts = %+v, want Tag=\"\" Flavor=full Force=true", *got)
	}
}

func TestRouterHandler_UpdateCore_NoArgumentStillReinstallsInTheChosenFlavor(t *testing.T) {
	h, got, _ := updateCoreHandler(t, "vendored")
	h.Config.XrayCoreFlavor = "lite"
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore}); err != nil {
		t.Fatal(err)
	}
	if !got.Force || got.Flavor != "lite" {
		t.Errorf("Ensure opts = %+v, want the explicit reinstall (Force) of the lite flavor", *got)
	}
}

func TestRouterHandler_UpdateCore_AutoClearsThePreferenceAndFullSetsIt(t *testing.T) {
	h, got, cfgPath := updateCoreHandler(t, "vendored")
	h.Config.XrayCoreFlavor = "lite"
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"full"}}); err != nil {
		t.Fatal(err)
	}
	if got.Flavor != "full" {
		t.Errorf("Flavor = %q, want full", got.Flavor)
	}
	if saved, _ := config.Load(cfgPath); saved.XrayCoreFlavor != "full" {
		t.Errorf("saved flavor = %q, want full", saved.XrayCoreFlavor)
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"auto"}}); err != nil {
		t.Fatal(err)
	}
	if got.Flavor != "" {
		t.Errorf("Flavor = %q, want none for auto", got.Flavor)
	}
	if saved, _ := config.Load(cfgPath); saved.XrayCoreFlavor != "" {
		t.Errorf("saved flavor = %q, want cleared by auto", saved.XrayCoreFlavor)
	}
}

func TestRouterHandler_UpdateCore_AFlavorThatChangedNothingSaysSo(t *testing.T) {
	h, _, cfgPath := updateCoreHandler(t, "existing") // Ensure found the right core already
	out, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"lite"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ничего не менял") {
		t.Errorf("out = %q, want it to say nothing was replaced", out)
	}
	if strings.Contains(out, "обновлён") {
		t.Errorf("out = %q: nothing was updated", out)
	}
	if saved, _ := config.Load(cfgPath); saved.XrayCoreFlavor != "lite" {
		t.Errorf("the preference still has to be recorded: %q", saved.XrayCoreFlavor)
	}
}

func TestRouterHandler_UpdateCore_AFailedFlavorSwitchIsNotRecorded(t *testing.T) {
	h, _, cfgPath := updateCoreHandler(t, "vendored")
	h.ensureCoreFn = func(context.Context, xraycore.Options) (string, error) {
		return "", fmt.Errorf("the lite build is not published for this tag")
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"lite"}}); err == nil {
		t.Fatal("expected the fetch error")
	}
	if h.Config.XrayCoreFlavor != "" {
		t.Errorf("flavor = %q, want the switch NOT recorded", h.Config.XrayCoreFlavor)
	}
	if _, err := os.Stat(cfgPath); err == nil {
		t.Error("config.json was written despite the failed switch")
	}
}

func TestRouterHandler_UpdateCore_AJunkWordIsRejectedBeforeAnyFetch(t *testing.T) {
	h, got, _ := updateCoreHandler(t, "vendored")
	_, err := h.Handle(context.Background(), Command{Action: ActionUpdateCore, Args: []string{"mini"}})
	if err == nil || !strings.Contains(err.Error(), "lite") {
		t.Fatalf("err = %v, want one that lists the accepted flavor words", err)
	}
	if got.Dest != "" {
		t.Error("Ensure was called despite a junk argument")
	}
}

func TestRouterHandler_EnsureCoreRepairKeepsTheChosenFlavor(t *testing.T) {
	h, got, _ := updateCoreHandler(t, "vendored")
	h.Config.XrayCoreTag = "v26.9.8"
	h.Config.XrayCoreFlavor = "lite"
	if _, err := h.Handle(context.Background(), Command{Action: ActionEnsureCore}); err != nil {
		t.Fatal(err)
	}
	if got.Flavor != "lite" || got.Tag != "v26.9.8" || got.Force {
		t.Errorf("Ensure opts = %+v, want the lite flavor of v26.9.8, not forced", *got)
	}
}

func TestCoreVersionLabel(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.4 linux/mipsle)", "Xray 26.11.9"},
		{"Xray 26.11.9 (Xray, Penetrates Everything.) lite-676eaf6 (go1.27.4 linux/mipsle)", "Xray 26.11.9 (облегчённое)"},
		{"Xray 26.12.22 (Xray, Penetrates Everything.) superlite-676eaf6.2 (go1.27.5 linux/mipsle)", "Xray 26.12.22 (супер-лёгкое)"},
		{"Xray 26.3.27", "Xray 26.3.27"},
		{"", ""},
	} {
		if got := CoreVersionLabel(tc.line); got != tc.want {
			t.Errorf("CoreVersionLabel(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

// The chain downloads install.sh into a directory whose name can be worked out
// ahead of time, in /tmp. A name that is taken is somebody else's: nothing is
// fetched into it, nothing is run, and it is not removed.
func TestSelfUpdateChain_ADirectoryThatIsTakenIsLeftAlone(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH to run the chain")
	}
	base := filepath.ToSlash(t.TempDir())
	dir, ran, after := base+"/work", base+"/ran", base+"/after"
	chain := selfUpdateChain("'"+dir+"'", ": > '"+dir+"/install.sh'", ": > '"+ran+"'", "; : > '"+after+"'")
	there := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}

	if out, err := exec.Command("sh", "-c", chain).CombinedOutput(); err != nil {
		t.Fatalf("with the name free: %v\n%s", err, out)
	}
	if !there(ran) || !there(after) || there(dir) {
		t.Fatalf("with the name free: ran %v, what goes last %v, the directory left %v; want true, true, false", there(ran), there(after), there(dir))
	}

	for _, path := range []string{ran, after} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	theirs := filepath.Join(dir, "theirs")
	if err := os.WriteFile(theirs, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("sh", "-c", chain).Run(); err == nil {
		t.Error("the chain reports success with its directory taken")
	}
	if there(ran) || there(dir+"/install.sh") {
		t.Error("the script was fetched or run with the directory taken")
	}
	if !there(theirs) {
		t.Error("what was in the taken directory was removed")
	}
	if !there(after) {
		t.Error("what goes last (the lock is removed there) did not run")
	}
}

// A chain that failed and left the program as it was takes its marker back. One
// that was cut short has not said what it left.
func TestSelfUpdateChangedNothing(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cut         error
		before, now string
		want        bool
	}{
		{"failed before opkg", nil, "100-5", "100-5", true},
		{"failed after opkg replaced the program", nil, "100-5", "220-9", false},
		{"no stamp was taken", nil, "", "", false},
		{"cut short, the program as it was so far", context.DeadlineExceeded, "100-5", "100-5", false},
	} {
		if got := selfUpdateChangedNothing(tc.cut, tc.before, tc.now); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
