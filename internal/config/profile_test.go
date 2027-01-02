package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func validProfile() Profile {
	return Profile{
		Remark:     "test",
		UUID:       "11111111-2222-3333-4444-555555555555",
		Address:    "example.com",
		Port:       443,
		Encryption: "none",
		Network:    "tcp",
		Security:   "none",
	}
}

func TestProfileValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(p *Profile)
		wantErr bool
	}{
		{"valid", func(p *Profile) {}, false},
		{"missing uuid", func(p *Profile) { p.UUID = "" }, true},
		{"missing address", func(p *Profile) { p.Address = "" }, true},
		{"port zero", func(p *Profile) { p.Port = 0 }, true},
		{"port too large", func(p *Profile) { p.Port = 70000 }, true},
		{"bad network", func(p *Profile) { p.Network = "kcp" }, true},
		{"xhttp network valid", func(p *Profile) { p.Network = "xhttp" }, false},
		// XR-01: h2/http are network values this project's own ImportKey
		// still treats as aliases of each other (TestProfile_ImportKey_
		// ChangesOnMeaningfulFields below), but real Xray-core v26.9.9
		// removed both as a transport entirely -- a profile using either
		// must now fail local validation instead of saving cleanly and
		// then refusing to start for real.
		{"http network no longer valid (removed upstream)", func(p *Profile) { p.Network = "http" }, true},
		{"h2 network no longer valid (removed upstream)", func(p *Profile) { p.Network = "h2" }, true},
		{"bad security", func(p *Profile) { p.Security = "aes" }, true},
		{"reality without pbk", func(p *Profile) { p.Security = "reality" }, true},
		{"reality without sni", func(p *Profile) {
			p.Security = "reality"
			p.PublicKey = "pk"
			p.ShortID = "sid"
		}, true},
		{"reality with pbk/sid/sni", func(p *Profile) {
			p.Security = "reality"
			p.PublicKey = "pk"
			p.ShortID = "sid"
			p.SNI = "www.example.com"
		}, false},
		// XR-01: verified against real Xray-core v26.9.9's own
		// infra/conf/transport_security.go -- the client-side REALITY
		// branch only bounds short_id's maximum length; hex.Decode on an
		// empty string returns (0, nil), not an error, so an empty
		// short_id decodes cleanly to 8 zero bytes and the real binary
		// accepts it (REALITY servers commonly list "" among their own
		// shortIds for exactly this). A profile with no short_id must be
		// accepted, not rejected the way it used to be.
		{"reality with pbk/sni but no short_id is valid", func(p *Profile) {
			p.Security = "reality"
			p.PublicKey = "pk"
			p.SNI = "www.example.com"
		}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validProfile()
			tc.mutate(&p)
			err := p.Validate()
			if tc.wantErr && err == nil {
				t.Errorf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestProfileValidate_Naive(t *testing.T) {
	valid := Profile{Protocol: "naive", Address: "n.example.com", Port: 443, User: "u", Password: "p"}
	if err := valid.Validate(); err != nil {
		t.Errorf("valid naive profile: unexpected error: %v", err)
	}
	// None of the vless-only fields (UUID, Network, Security, ...) are set
	// above, and that's fine -- naive doesn't need them.

	cases := []struct {
		name   string
		mutate func(p *Profile)
	}{
		{"missing address", func(p *Profile) { p.Address = "" }},
		{"port zero", func(p *Profile) { p.Port = 0 }},
		{"port too large", func(p *Profile) { p.Port = 70000 }},
		{"missing user", func(p *Profile) { p.User = "" }},
		{"missing password", func(p *Profile) { p.Password = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := valid
			c.mutate(&p)
			if err := p.Validate(); err == nil {
				t.Error("expected an error, got nil")
			}
		})
	}
}

func TestProfileValidate_UnknownProtocol(t *testing.T) {
	p := Profile{Protocol: "wireguard", Address: "a.example.com", Port: 443}
	if err := p.Validate(); err == nil {
		t.Error("expected an error for an unrecognized protocol")
	}
}

func TestConfigDefault(t *testing.T) {
	c := Default()
	if c.Variant != VariantFull {
		t.Errorf("Default().Variant = %q, want %q", c.Variant, VariantFull)
	}
	if c.PrimaryIndex != -1 || c.BackupIndex != -1 {
		t.Errorf("Default() indices = (%d, %d), want (-1, -1)", c.PrimaryIndex, c.BackupIndex)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Default() should validate cleanly: %v", err)
	}
	if c.Primary() != nil || c.Backup() != nil {
		t.Errorf("Default() should have no primary/backup profile")
	}
}

func TestConfigLoad_MissingFile(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(filepath.Join(dir, "does-not-exist.json"))
	if err != nil {
		t.Fatalf("Load of missing file should not error, got: %v", err)
	}
	if c.Variant != VariantFull || len(c.Profiles) != 0 {
		t.Errorf("Load of missing file should return Default(), got %#v", c)
	}
}

func TestConfigSaveLoad_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	c := Default()
	c.Profiles = []Profile{validProfile(), validProfile()}
	c.Profiles[1].Remark = "backup"
	c.Profiles[1].Address = "backup.example.com"
	c.PrimaryIndex = 0
	c.BackupIndex = 1
	c.Subscription = &Subscription{URL: "https://sub.example.com/feed"}
	c.Routing.Lists = []RouteList{
		{Name: "youtube", Entries: []string{"youtube.com"}, Preset: "youtube", PresetRev: "abc123def456"},
		{Name: "hand", Entries: []string{"example.org"}},
	}

	if err := c.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if len(loaded.Routing.Lists) != 2 {
		t.Fatalf("len(Routing.Lists) = %d, want 2", len(loaded.Routing.Lists))
	}
	if loaded.Routing.Lists[0].Preset != "youtube" || loaded.Routing.Lists[0].PresetRev != "abc123def456" {
		t.Errorf("preset binding lost: %+v", loaded.Routing.Lists[0])
	}
	if loaded.Routing.Lists[1].Preset != "" {
		t.Errorf("hand-made list gained a Preset: %+v", loaded.Routing.Lists[1])
	}

	if loaded.Variant != c.Variant {
		t.Errorf("Variant = %q, want %q", loaded.Variant, c.Variant)
	}
	if len(loaded.Profiles) != 2 {
		t.Fatalf("len(Profiles) = %d, want 2", len(loaded.Profiles))
	}
	if loaded.Primary().Address != "example.com" {
		t.Errorf("Primary().Address = %q, want %q", loaded.Primary().Address, "example.com")
	}
	if loaded.Backup().Address != "backup.example.com" {
		t.Errorf("Backup().Address = %q, want %q", loaded.Backup().Address, "backup.example.com")
	}
	if loaded.Subscription == nil || loaded.Subscription.URL != "https://sub.example.com/feed" {
		t.Errorf("Subscription = %#v, want URL https://sub.example.com/feed", loaded.Subscription)
	}
}

func TestConfigSave_RefusesInvalid(t *testing.T) {
	dir := t.TempDir()
	c := Default()
	c.PrimaryIndex = 5 // out of range, no profiles configured
	if err := c.Save(filepath.Join(dir, "config.json")); err == nil {
		t.Error("Save should refuse an invalid config, got nil error")
	}
}

func TestConfigValidate_ProfileIndicesOutOfRange(t *testing.T) {
	c := Default()
	c.Profiles = []Profile{validProfile()}

	c.PrimaryIndex = 1 // only index 0 exists
	if err := c.Validate(); err == nil {
		t.Error("expected error for out-of-range primary_index")
	}

	c.PrimaryIndex = 0
	c.BackupIndex = -2 // below the -1 "unset" sentinel
	if err := c.Validate(); err == nil {
		t.Error("expected error for backup_index below the -1 unset sentinel")
	}
}

func TestConfigValidate_DisabledInbounds(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil || c.Failover.LocalProxy().String() != "socks5h://127.0.0.1:1080" || c.Failover.HTTPInbound() != 1081 {
		t.Fatalf("defaults: %+v, %v", c.Failover, err)
	}
	c.Failover.SOCKSDisabled = true
	if c.Proxy0Port() != 0 || c.Validate() == nil {
		t.Fatal("managed Proxy0 points to disabled SOCKS5")
	}
	c.Proxy0.Protocol = "http"
	if err := c.Validate(); err != nil || c.Proxy0Port() != 1081 {
		t.Fatalf("HTTP only: %v", err)
	}
	c.Failover.HTTPDisabled = true
	c.Proxy0.Enabled = false
	if c.Validate() == nil || c.Failover.LocalProxy() != nil {
		t.Fatal("no local proxy left")
	}
	c.Failover.SOCKSDisabled = false
	c.Proxy0.Enabled = true
	if c.Validate() == nil {
		t.Fatal("managed Proxy0 points to disabled HTTP")
	}
}

func TestConfigValidate_PortsOutOfRange(t *testing.T) {
	for _, tc := range []struct {
		name  string
		apply func(*Config)
	}{
		{"socks too low", func(c *Config) { c.Failover.SOCKSPort = 0 }},
		{"http too high", func(c *Config) { c.Failover.HTTPPort = 65536 }},
		{"pretest negative", func(c *Config) { c.Failover.PretestPort = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.apply(c)
			if err := c.Validate(); err == nil {
				t.Error("expected an out-of-range port error")
			}
		})
	}
}

func TestConfigValidate_SOCKSAndHTTPMustDiffer(t *testing.T) {
	c := Default()
	c.Failover.HTTPPort = c.Failover.SOCKSPort
	if err := c.Validate(); err == nil {
		t.Error("expected an error when socks_port == http_port")
	}
}

// TestConfigValidate_PortConflictsWithNaiveSidecar is the regression
// test for CFG-02's concrete example: HTTP=11082 colliding with the
// naive production sidecar's port at the default pretest_port=11080
// (PretestPort+2) -- previously accepted outright by setPorts, which
// only checked the 1-65535 range and SOCKS != HTTP.
func TestConfigValidate_PortConflictsWithNaiveSidecar(t *testing.T) {
	c := Default()
	if c.Failover.PretestPort != 11080 {
		t.Fatalf("test assumes the default pretest_port is 11080, got %d", c.Failover.PretestPort)
	}
	c.Failover.HTTPPort = c.Failover.PretestPort + 2 // 11082, the naive production sidecar's own port
	if err := c.Validate(); err == nil {
		t.Error("expected a conflict error for http_port landing on the naive production sidecar's port")
	}

	c2 := Default()
	c2.Failover.SOCKSPort = c2.Failover.PretestPort + 3 // the naive pretest sidecar's own port
	if err := c2.Validate(); err == nil {
		t.Error("expected a conflict error for socks_port landing on the naive pretest sidecar's port")
	}
}

// TestConfigValidate_PortConflictsWithAdaptiveRouting covers the other
// concrete audit example: SOCKS colliding with the adaptive-routing
// dokodemo-door inbound, but only while adaptive routing is actually on
// -- an unused port isn't a real conflict.
func TestConfigValidate_PortConflictsWithAdaptiveRouting(t *testing.T) {
	c := Default()
	c.AdaptiveRoute.Enabled = true
	c.Failover.SOCKSPort = DefaultAdaptiveRoutePort
	if err := c.Validate(); err == nil {
		t.Error("expected a conflict error for socks_port landing on the enabled adaptive-routing port")
	}

	c.AdaptiveRoute.Enabled = false
	if err := c.Validate(); err != nil {
		t.Errorf("the same port number should not conflict once adaptive routing is off: %v", err)
	}
}

// TestConfigValidate_WGTransportPortDoesNotFalselyConflict confirms
// WGTransport's port is excluded from the TCP conflict check -- it's a
// UDP inbound, so sharing a number with SOCKS/HTTP (both TCP) is not
// actually a collision at the OS level.
func TestConfigValidate_WGTransportPortDoesNotFalselyConflict(t *testing.T) {
	c := Default()
	c.WGTransport.Port = c.Failover.SOCKSPort
	if err := c.Validate(); err != nil {
		t.Errorf("a UDP WGTransport port matching the TCP SOCKS port should not be flagged as a conflict: %v", err)
	}
}

func TestConfigValidate_Proxy0Protocol(t *testing.T) {
	c := Default()
	for _, ok := range []string{"", "socks5", "http"} {
		c.Proxy0.Protocol = ok
		if err := c.Validate(); err != nil {
			t.Errorf("proxy0.protocol %q: unexpected error %v", ok, err)
		}
	}
	c.Proxy0.Protocol = "ftp"
	if err := c.Validate(); err == nil {
		t.Error("proxy0.protocol \"ftp\": expected an error")
	}
}

func TestConfigValidate_Proxy0MSSClamp(t *testing.T) {
	c := Default()
	for _, ok := range []int{0, -1, 1200, 1360, 1452} {
		c.Proxy0.MSSClamp = ok
		if err := c.Validate(); err != nil {
			t.Errorf("proxy0.mss_clamp %d: unexpected error %v", ok, err)
		}
	}
	for _, bad := range []int{1, 1199, 1453, 9000} {
		c.Proxy0.MSSClamp = bad
		if err := c.Validate(); err == nil {
			t.Errorf("proxy0.mss_clamp %d: expected an error", bad)
		}
	}
}

func TestProxy0MSSClampValueAndText(t *testing.T) {
	cases := []struct {
		raw       int
		wantValue int
		wantText  string
	}{
		{0, DefaultMSSClamp, "авто (1360)"},
		{-1, 0, "выкл"},
		{1400, 1400, "1400"},
	}
	for _, tc := range cases {
		p := Proxy0Config{MSSClamp: tc.raw}
		if got := p.MSSClampValue(); got != tc.wantValue {
			t.Errorf("MSSClampValue(%d) = %d, want %d", tc.raw, got, tc.wantValue)
		}
		if got := p.MSSClampText(); got != tc.wantText {
			t.Errorf("MSSClampText(%d) = %q, want %q", tc.raw, got, tc.wantText)
		}
	}
}

func TestParseMSSClampArg(t *testing.T) {
	ok := map[string]int{
		"auto": 0, "AUTO": 0, "": 0, "default": 0,
		"off": -1, "none": -1, "0": -1,
		"1200": 1200, "1360": 1360, "1452": 1452, " 1400 ": 1400,
	}
	for in, want := range ok {
		got, err := ParseMSSClampArg(in)
		if err != nil || got != want {
			t.Errorf("ParseMSSClampArg(%q) = (%d, %v), want (%d, nil)", in, got, err, want)
		}
	}
	for _, bad := range []string{"1199", "1453", "abc", "1360px", "-5"} {
		if _, err := ParseMSSClampArg(bad); err == nil {
			t.Errorf("ParseMSSClampArg(%q): expected an error", bad)
		}
	}
}

func TestConfigValidate_Proxy0Interface(t *testing.T) {
	c := Default()
	for _, ok := range []string{"", "Proxy0", "Proxy1", "Proxy12"} {
		c.Proxy0.Interface = ok
		if err := c.Validate(); err != nil {
			t.Errorf("proxy0.interface %q: unexpected error %v", ok, err)
		}
	}
	for _, bad := range []string{"proxy0", "Proxy", "Proxy 1", "Proxy0x", "eth0"} {
		c.Proxy0.Interface = bad
		if err := c.Validate(); err == nil {
			t.Errorf("proxy0.interface %q: expected an error", bad)
		}
	}
}

func TestValidProxyIface(t *testing.T) {
	for _, ok := range []string{"", "Proxy0", "Proxy7", "Proxy100"} {
		if !ValidProxyIface(ok) {
			t.Errorf("ValidProxyIface(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"proxy1", "Proxy", "Proxy1 ", " Proxy1", "Prox1"} {
		if ValidProxyIface(bad) {
			t.Errorf("ValidProxyIface(%q) = true, want false", bad)
		}
	}
}

func TestValidRouteIfaceAndWGIface(t *testing.T) {
	for _, ok := range []string{"", "Proxy0", "Proxy7", "Wireguard0", "Wireguard4", "Wireguard42", "OpkgTun0", "OpkgTun12"} {
		if !ValidRouteIface(ok) {
			t.Errorf("ValidRouteIface(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"wireguard0", "Wireguard", "WireGuard0", "eth0", "Proxy 0", "opkgtun0", "OpkgTun", "OpkgTun0 ", "Opkgtun0"} {
		if ValidRouteIface(bad) {
			t.Errorf("ValidRouteIface(%q) = true, want false", bad)
		}
	}
	if ValidWGIface("") || ValidWGIface("Proxy0") || ValidWGIface("OpkgTun0") || !ValidWGIface("Wireguard4") {
		t.Error("ValidWGIface: want only Wireguard<n>")
	}
	if ValidTunIface("") || ValidTunIface("Wireguard0") || ValidTunIface("opkgtun0") || ValidTunIface("OpkgTun") || !ValidTunIface("OpkgTun3") {
		t.Error("ValidTunIface: want only OpkgTun<n>")
	}
}

func TestTunTransportConfig_Defaults(t *testing.T) {
	var c TunTransportConfig
	if c.TunAddr() != DefaultTunAddr || c.TunMTU() != DefaultTunMTU {
		t.Errorf("zero-value defaults = %s/%d", c.TunAddr(), c.TunMTU())
	}
	if c.DeviceName() != "" {
		t.Errorf("DeviceName with no iface = %q, want empty", c.DeviceName())
	}
	c = TunTransportConfig{Iface: "OpkgTun2", Addr: "10.9.9.9", MTU: 1400}
	if c.TunAddr() != "10.9.9.9" || c.TunMTU() != 1400 {
		t.Errorf("explicit values not honored: %+v", c)
	}
	// ndm lowercases the whole name for the kernel device.
	if got := c.DeviceName(); got != "opkgtun2" {
		t.Errorf("DeviceName = %q, want opkgtun2", got)
	}
	// A hand-edited bad name must not become a device name.
	if got := (TunTransportConfig{Iface: "eth0"}).DeviceName(); got != "" {
		t.Errorf("DeviceName(eth0) = %q, want empty", got)
	}
}

func TestConfigValidate_TunTransport(t *testing.T) {
	c := Default()
	c.TunTransport = TunTransportConfig{Enabled: true, Iface: "OpkgTun0", Addr: "172.31.254.2", MTU: 1280}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid TUN transport rejected: %v", err)
	}
	for _, mut := range []func(*TunTransportConfig){
		func(c *TunTransportConfig) { c.Iface = "tun0" },
		func(c *TunTransportConfig) { c.Iface = "Wireguard4" },
		func(c *TunTransportConfig) { c.Addr = "not-an-ip" },
		func(c *TunTransportConfig) { c.Addr = "fe80::1" },
		func(c *TunTransportConfig) { c.MTU = 900 },
		func(c *TunTransportConfig) { c.MTU = 9000 },
	} {
		cc := Default()
		cc.TunTransport = c.TunTransport
		mut(&cc.TunTransport)
		if err := cc.Validate(); err == nil {
			t.Errorf("mutated TUN transport passed Validate: %+v", cc.TunTransport)
		}
	}
}

// A config.json written before the feature existed has no tun_transport key
// at all: it must load as off.
func TestTunTransport_AbsentMeansOff(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"wg_transport":{"enabled":false}}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.TunTransport.Enabled || c.TunTransport.Iface != "" {
		t.Errorf("absent tun_transport = %+v, want zero", c.TunTransport)
	}
}

func TestWGTransportConfig_Defaults(t *testing.T) {
	var w WGTransportConfig
	if w.WGPort() != DefaultWGPort || w.WGAddr() != DefaultWGAddr || w.WGMTU() != DefaultWGMTU {
		t.Errorf("zero-value defaults = %d/%s/%d", w.WGPort(), w.WGAddr(), w.WGMTU())
	}
	w = WGTransportConfig{Port: 51820, Addr: "10.9.9.9", MTU: 1400}
	if w.WGPort() != 51820 || w.WGAddr() != "10.9.9.9" || w.WGMTU() != 1400 {
		t.Errorf("explicit values not honored: %+v", w)
	}
	if w.Ready() {
		t.Error("Ready() true without key material")
	}
}

func TestWGTransportConfig_EnsureKeys(t *testing.T) {
	var w WGTransportConfig
	gen, err := w.EnsureKeys()
	if err != nil || !gen {
		t.Fatalf("EnsureKeys first call = (%v, %v), want (true, nil)", gen, err)
	}
	if !ValidWGKey(w.XraySecretKey) || !ValidWGKey(w.XrayPublicKey) || !ValidWGKey(w.PSK) {
		t.Fatalf("EnsureKeys left invalid keys: %+v", w)
	}
	priv := w.XraySecretKey
	gen, err = w.EnsureKeys()
	if err != nil || gen || w.XraySecretKey != priv {
		t.Errorf("EnsureKeys second call regenerated: gen=%v key changed=%v", gen, w.XraySecretKey != priv)
	}
}

func TestConfigValidate_WGTransport(t *testing.T) {
	c := Default()
	c.WGTransport = WGTransportConfig{Enabled: true, Iface: "Wireguard4", Port: DefaultWGPort, Addr: "172.31.209.2", MTU: 1280}
	if _, err := c.WGTransport.EnsureKeys(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid WG transport rejected: %v", err)
	}
	for _, mut := range []func(*WGTransportConfig){
		func(w *WGTransportConfig) { w.Iface = "wg0" },
		func(w *WGTransportConfig) { w.Port = 70000 },
		func(w *WGTransportConfig) { w.Addr = "not-an-ip" },
		func(w *WGTransportConfig) { w.MTU = 900 },
		func(w *WGTransportConfig) { w.PSK = "truncated" },
	} {
		cc := Default()
		cc.WGTransport = c.WGTransport
		mut(&cc.WGTransport)
		if err := cc.Validate(); err == nil {
			t.Errorf("mutated WG transport passed Validate: %+v", cc.WGTransport)
		}
	}
}

func TestValidXrayCoreTag(t *testing.T) {
	for _, ok := range []string{"", "v26.3.27", "v26.9.8", "v1.0.0"} {
		if !ValidXrayCoreTag(ok) {
			t.Errorf("ValidXrayCoreTag(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"26.3.27", "v26.3", "v26.3.27-rc1", "latest", "v26.3.27 "} {
		if ValidXrayCoreTag(bad) {
			t.Errorf("ValidXrayCoreTag(%q) = true, want false", bad)
		}
	}
}

func TestConfigValidate_XrayCoreTag(t *testing.T) {
	c := Default()
	c.XrayCoreTag = "v26.9.8"
	if err := c.Validate(); err != nil {
		t.Errorf("xray_core_tag v26.9.8: unexpected error %v", err)
	}
	c.XrayCoreTag = "nightly"
	if err := c.Validate(); err == nil {
		t.Error("xray_core_tag \"nightly\": expected an error")
	}
}

func TestValidXrayCoreFlavor(t *testing.T) {
	for _, ok := range []string{"", "full", "lite"} {
		if !ValidXrayCoreFlavor(ok) {
			t.Errorf("ValidXrayCoreFlavor(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"Lite", "FULL", "auto", "mini", " lite", "lite "} {
		if ValidXrayCoreFlavor(bad) {
			t.Errorf("ValidXrayCoreFlavor(%q) = true, want false", bad)
		}
	}
}

func TestConfigValidate_XrayCoreFlavor(t *testing.T) {
	c := Default()
	for _, ok := range []string{"", "full", "lite"} {
		c.XrayCoreFlavor = ok
		if err := c.Validate(); err != nil {
			t.Errorf("xray_core_flavor %q: unexpected error %v", ok, err)
		}
	}
	c.XrayCoreFlavor = "mini"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "xray_core_flavor") {
		t.Errorf("xray_core_flavor \"mini\": err = %v, want one naming the field", err)
	}
}

func TestXrayCoreFlavor_PersistsAndStaysOutOfTheFileWhenUnset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := Default()
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "xray_core_flavor") {
		t.Errorf("an unset flavor must not appear in config.json (omitempty):\n%s", raw)
	}
	c.XrayCoreFlavor = "lite"
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || got.XrayCoreFlavor != "lite" {
		t.Errorf("Load = (%q, %v), want the lite flavor back", got.XrayCoreFlavor, err)
	}
}

func TestConfigValidate_XHTTPMode(t *testing.T) {
	c := Default()
	for _, ok := range []string{"", "auto", "packet-up", "stream-up", "stream-one"} {
		c.XHTTPMode = ok
		if err := c.Validate(); err != nil {
			t.Errorf("xhttp_mode %q: unexpected error %v", ok, err)
		}
	}
	c.XHTTPMode = "turbo"
	if err := c.Validate(); err == nil {
		t.Error("xhttp_mode \"turbo\": expected an error")
	}
}

func TestProfileValidate_XHTTPExtra(t *testing.T) {
	p := validProfile()
	p.XHTTPExtra = []byte(`{"xmux":{"maxConcurrency":"16-32"}}`)
	if err := p.Validate(); err != nil {
		t.Errorf("valid xhttp_extra rejected: %v", err)
	}
	p.XHTTPExtra = []byte(`["not","an","object"]`)
	if err := p.Validate(); err == nil {
		t.Error("xhttp_extra that isn't a JSON object should be rejected")
	}
	p.XHTTPExtra = []byte(`{broken`)
	if err := p.Validate(); err == nil {
		t.Error("invalid-JSON xhttp_extra should be rejected")
	}
}

func TestConfigSave_CreatesConfigDir(t *testing.T) {
	// Save on a fresh box, before postinst-setup has made the dir.
	path := filepath.Join(t.TempDir(), "etc", "keenetic-xray", "config.json")
	if err := Default().Save(path); err != nil {
		t.Fatalf("Save into a missing dir: %v", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load back: %v", err)
	}
}

func TestConfigSchemaVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// Save always stamps the current version.
	if err := Default().Save(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), `"schema_version": `+strconv.Itoa(CurrentSchemaVersion)) {
		t.Errorf("saved config missing schema_version:\n%s", b)
	}

	// A pre-versioning file (no field -> 0) loads and is migrated forward.
	old := `{"variant":"full","primary_index":-1,"backup_index":-1}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load of a v0 config: %v", err)
	}
	if c.SchemaVersion != CurrentSchemaVersion {
		t.Errorf("v0 config not migrated: SchemaVersion = %d", c.SchemaVersion)
	}

	// A file from a newer schema is refused, not silently misread.
	future := `{"schema_version":999,"variant":"full","primary_index":-1,"backup_index":-1}`
	if err := os.WriteFile(path, []byte(future), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("Load of a newer-schema config should error")
	}
}

func TestConfigSave_AtomicNoTempLeft(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// Several saves in a row -- no ".config-*.json.tmp" should linger, and
	// the file stays loadable throughout.
	for i := 0; i < 5; i++ {
		if err := Default().Save(path); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".config-") {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("config unreadable after repeated atomic saves: %v", err)
	}
}

func TestClassifyRouteEntry(t *testing.T) {
	okCases := []struct {
		in   string
		kind RouteEntryKind
		norm string
	}{
		{"youtube.com", RouteDomain, "youtube.com"},
		{"  WWW.Example.CO.UK. ", RouteDomain, "www.example.co.uk"},
		{"sub-domain.a.io", RouteDomain, "sub-domain.a.io"},
		{"8.8.8.8", RouteSubnet, "8.8.8.8"},
		{"1.2.3.0/24", RouteSubnet, "1.2.3.0/24"},
		{"1.2.3.4/24", RouteSubnet, "1.2.3.0/24"}, // canonicalized
		{"203.0.113.7/32", RouteSubnet, "203.0.113.7"},
	}
	for _, c := range okCases {
		k, n, err := ClassifyRouteEntry(c.in)
		if err != nil {
			t.Errorf("ClassifyRouteEntry(%q): unexpected error %v", c.in, err)
			continue
		}
		if k != c.kind || n != c.norm {
			t.Errorf("ClassifyRouteEntry(%q) = (%v, %q), want (%v, %q)", c.in, k, n, c.kind, c.norm)
		}
	}

	badCases := []string{
		"", "   ", "*.youtube.com", "youtube.*",
		"2001:db8::1", "::/0", "[::1]",
		"0.0.0.0/0", "10.0.0.0/8", "192.168.1.0/24", "172.20.0.0/16",
		"127.0.0.1", "169.254.1.1", "224.0.0.1",
		"пример.рф", "not a domain", "1.2.3", "1.2.3.4.5",
	}
	for _, c := range badCases {
		if _, _, err := ClassifyRouteEntry(c); err == nil {
			t.Errorf("ClassifyRouteEntry(%q): expected an error", c)
		}
	}
}

func TestSanitizeRouteListName(t *testing.T) {
	cases := map[string]string{
		"youtube":                                "youtube",
		"  My List!  ":                           "my-list",
		"соцсети":                                "",
		"a__b--c":                                "a-b-c",
		"----":                                   "",
		"VeryLongNameThatExceedsTwentyFourChars": "verylongnamethatexceedst",
	}
	for in, want := range cases {
		if got := SanitizeRouteListName(in); got != want {
			t.Errorf("SanitizeRouteListName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRoutingConfig_Validate(t *testing.T) {
	ok := RoutingConfig{Lists: []RouteList{
		{Name: "youtube", Entries: []string{"youtube.com", "1.2.3.0/24"}},
		{Name: "work", Entries: []string{"corp.example"}, Interface: "Proxy1", Disabled: true},
	}}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid routing config rejected: %v", err)
	}

	bad := []RoutingConfig{
		{Lists: []RouteList{{Name: "соцсети", Entries: nil}}},                                // unusable name
		{Lists: []RouteList{{Name: "a"}, {Name: "A"}}},                                       // collide to "a"
		{Lists: []RouteList{{Name: "x", Entries: []string{"192.168.0.0/16"}}}},               // private subnet
		{Lists: []RouteList{{Name: "x", Interface: "eth0", Entries: []string{"a.io"}}}},      // bad iface
		{Lists: []RouteList{{Name: "x", Entries: make([]string, MaxRouteEntriesPerList+1)}}}, // too many
	}
	for i, rc := range bad {
		if err := rc.Validate(); err == nil {
			t.Errorf("bad routing config %d accepted", i)
		}
	}
}

func TestConfig_Proxy0Port(t *testing.T) {
	c := Default() // SOCKSPort 1080, HTTPPort 1081 from DefaultFailoverConfig
	if got := c.Proxy0Port(); got != c.Failover.SOCKSPort {
		t.Errorf("Proxy0Port() default = %d, want SOCKS port %d", got, c.Failover.SOCKSPort)
	}
	c.Proxy0.Protocol = "http"
	if got := c.Proxy0Port(); got != c.Failover.HTTPPort {
		t.Errorf("Proxy0Port() http = %d, want HTTP port %d", got, c.Failover.HTTPPort)
	}
}

func TestProfileImportKey(t *testing.T) {
	base := Profile{
		Remark: "Alpha", UUID: "11111111-2222-3333-4444-555555555555",
		Address: "a.example.com", Port: 443, Network: "tcp", Security: "none",
	}
	key := base.ImportKey()
	if len(key) != 16 {
		t.Fatalf("ImportKey = %q, want 16 hex chars", key)
	}

	// Identity fields that must NOT change the key: display name, every
	// credential, and pure tuning.
	for _, mut := range []func(p *Profile){
		func(p *Profile) { p.Remark = "totally different name" },
		func(p *Profile) { p.UUID = "99999999-9999-9999-9999-999999999999" },
		func(p *Profile) { p.PublicKey = "rotatedREALITYkey"; p.ShortID = "ff00ff00" },
		func(p *Profile) { p.Flow = "xtls-rprx-vision" },
		func(p *Profile) { p.Fingerprint = "chrome" },
		func(p *Profile) { p.ALPN = []string{"h2"} },
		func(p *Profile) { p.XHTTPExtra = json.RawMessage(`{"xmux":{"maxConcurrency":"8"}}`) },
		func(p *Profile) { p.Address = "  A.EXAMPLE.COM " }, // trim + case fold
	} {
		p := base
		mut(&p)
		if got := p.ImportKey(); got != key {
			t.Errorf("ImportKey changed on a non-identity mutation: %q != %q", got, key)
		}
	}

	// Fields that MUST fork the identity (different server / endpoint).
	for name, mut := range map[string]func(p *Profile){
		"address":     func(p *Profile) { p.Address = "b.example.com" },
		"port":        func(p *Profile) { p.Port = 8443 },
		"network":     func(p *Profile) { p.Network = "ws" },
		"security":    func(p *Profile) { p.Security = "tls" },
		"sni":         func(p *Profile) { p.SNI = "cdn.example.com" },
		"host":        func(p *Profile) { p.Host = "front.example.com" },
		"path":        func(p *Profile) { p.Path = "/other" },
		"serviceName": func(p *Profile) { p.ServiceName = "grpcSvc" },
		"mode":        func(p *Profile) { p.Mode = "stream-up" },
		// Regression: a tcp-network profile's headerType (plain vs HTTP
		// header camouflage) changes wire behavior exactly like the other
		// per-transport tuning fields above, but was left out of the
		// identity tuple -- two profiles at the same endpoint differing
		// only by headerType collided to one ImportKey, so UpsertProfile
		// silently overwrote one with the other instead of keeping both.
		"headerType": func(p *Profile) { p.HeaderType = "http" },
		// A naive profile parked at the exact same host:port as this vless
		// one must not collide with it in the pool.
		"protocol": func(p *Profile) { p.Protocol = "naive" },
	} {
		p := base
		mut(&p)
		if p.ImportKey() == key {
			t.Errorf("ImportKey did NOT change when %s changed", name)
		}
	}

	// h2 and http are the same transport.
	h2, htReq := base, base
	h2.Network, htReq.Network = "h2", "http"
	if h2.ImportKey() != htReq.ImportKey() {
		t.Error("h2 and http should hash to the same ImportKey")
	}

	// "" and "vless" are the same protocol -- every config written before
	// Protocol existed is implicitly vless.
	implicit, explicit := base, base
	explicit.Protocol = "vless"
	if implicit.ImportKey() != explicit.ImportKey() {
		t.Error(`Protocol "" and "vless" should hash identically`)
	}
}

func TestProfileImportKey_Naive(t *testing.T) {
	base := Profile{
		Remark: "N1", Protocol: "naive", Address: "n.example.com", Port: 443,
		SNI: "n.example.com", User: "alice", Password: "secret1",
	}
	key := base.ImportKey()

	// Basic-auth credentials are, well, credentials -- rotating them must
	// not fork identity, exactly like UUID rotation for vless.
	rotated := base
	rotated.User, rotated.Password = "bob", "secret2"
	if rotated.ImportKey() != key {
		t.Error("naive User/Password rotation should not change ImportKey")
	}

	// Renaming doesn't fork it either.
	renamed := base
	renamed.Remark = "N1 renamed"
	if renamed.ImportKey() != key {
		t.Error("naive Remark change should not change ImportKey")
	}

	// Moving to a different server forks it.
	moved := base
	moved.Address = "other.example.com"
	if moved.ImportKey() == key {
		t.Error("changing naive Address should change ImportKey")
	}
}

// TestConfig_UpsertProfile_MatchesByImportKeyNotUUID is the regression
// test for a live incident: a shared Subscription and a slot's own
// PrimarySource both listed the same physical REALITY endpoint, but the
// provider issues a fresh UUID/public_key/short_id per link -- so the old
// UUID+Address+Port identity check never recognized them as the same
// server and every sub_refresh left the subscription's stale copy
// orphaned in the pool. UpsertProfile must key on Profile.ImportKey (the
// connection fingerprint) so the second insert overwrites the first
// instead of forking it.
func TestConfig_UpsertProfile_MatchesByImportKeyNotUUID(t *testing.T) {
	c := &Config{}
	first := Profile{
		Remark: "🇷🇺 one|📊405.50GB", UUID: "11111111-2222-3333-4444-555555555555",
		Address: "vpn.example.com", Port: 443, Network: "xhttp", Security: "reality",
		SNI: "vpn.example.com", Path: "/", Mode: "auto",
		Fingerprint: "edge", PublicKey: "old-public-key", ShortID: "aa11",
	}
	idx := c.UpsertProfile(first)
	if idx != 0 || len(c.Profiles) != 1 {
		t.Fatalf("after first insert: idx=%d len=%d, want 0,1", idx, len(c.Profiles))
	}

	// Same endpoint, reissued credentials (different link, e.g. 🔗
	// Источники pinned on top of the shared subscription).
	reissued := first
	reissued.Remark = "🇷🇺 one|📊489.78GB"
	reissued.UUID = "66666666-7777-8888-9999-000000000000"
	reissued.Fingerprint = "chrome"
	reissued.PublicKey = "new-public-key"
	reissued.ShortID = "bb22"

	idx = c.UpsertProfile(reissued)
	if idx != 0 || len(c.Profiles) != 1 {
		t.Fatalf("after reissued insert: idx=%d len=%d, want 0,1 (must overwrite, not duplicate)", idx, len(c.Profiles))
	}
	if c.Profiles[0].UUID != reissued.UUID {
		t.Errorf("Profiles[0].UUID = %q, want the reissued %q", c.Profiles[0].UUID, reissued.UUID)
	}

	// A genuinely different endpoint must still append, not collide.
	other := first
	other.Remark = "🇷🇺|📊496.13GB"
	other.Address = "other.example.net"
	other.SNI = "other.example.net"
	idx = c.UpsertProfile(other)
	if idx != 1 || len(c.Profiles) != 2 {
		t.Fatalf("after distinct endpoint insert: idx=%d len=%d, want 1,2", idx, len(c.Profiles))
	}
}

// Clone's copy has to be a whole one: the daemon takes it for its own while the
// bot goes on writing to the original (failover.Daemon.ReloadConfig).
func TestClone_SharesNothing(t *testing.T) {
	c := Default()
	c.Profiles = []Profile{
		{Remark: "srv1", UUID: "11111111-2222-3333-4444-555555555555", Address: "a.example.com", Port: 443},
		{Remark: "awg1", Protocol: "awg", Address: "b.example.com", Port: 51820, AWG: &AmneziaWGParams{PrivateKey: "key"}},
	}
	c.PrimaryIndex, c.BackupIndex = 0, 1
	c.Subscription = &Subscription{URL: "https://sub.example.com/one"}
	c.PrimarySource = &SlotSource{URL: "https://s.example/one"}
	c.DNS.DoH = []DNSHostHTTPS{{URL: "https://dns.example.com/dns-query"}}

	d := c.Clone()
	if !reflect.DeepEqual(c, d) {
		t.Fatalf("the copy differs from the original:\n%+v\n%+v", c, d)
	}

	same := c.Profiles[0]
	same.Remark = "srv1, renamed"
	if i := d.UpsertProfile(same); i != 0 {
		t.Fatalf("UpsertProfile put the same server at %d, want it replaced in place", i)
	}
	d.Profiles[1].AWG.PrivateKey = "another"
	d.Subscription.URL = "https://sub.example.com/two"
	d.PrimarySource.URL = "https://s.example/two"
	d.DNS.DoH[0].URL = "https://dns.example.net/dns-query"

	if c.Profiles[0].Remark != "srv1" || c.Profiles[1].AWG.PrivateKey != "key" ||
		c.Subscription.URL != "https://sub.example.com/one" || c.PrimarySource.URL != "https://s.example/one" ||
		c.DNS.DoH[0].URL != "https://dns.example.com/dns-query" {
		t.Errorf("writing to the copy changed the original: %+v", c)
	}
}

func TestRedacted(t *testing.T) {
	c := &Config{
		Profiles: []Profile{
			{
				Remark: "srv1", UUID: "11111111-2222-3333-4444-555555555555",
				Address: "server.example.com", Port: 443, Security: "reality",
				PublicKey: "abcdefPUBKEY", ShortID: "0a1b2c3d", SNI: "www.microsoft.com",
			},
			{
				Remark: "naive1", Protocol: "naive",
				Address: "naive.example.com", Port: 443,
				User: "alice", Password: "hunter2",
			},
		},
		Subscription:  &Subscription{URL: "https://sub.example.com/secret-token/abc"},
		PrimarySource: &SlotSource{URL: "https://s.example/tok"},
	}
	c.WGTransport.XraySecretKey = "SECRETKEY123"
	c.WGTransport.PSK = "PSK123"
	c.DNS.DoH = []DNSHostHTTPS{{URL: "https://dns.example.com/dns-query/client-token"}}

	r := c.Redacted()

	if c.Profiles[0].UUID == "<redacted>" {
		t.Fatal("Redacted mutated the original")
	}
	if r.Profiles[0].UUID != "<redacted>" || r.Profiles[0].PublicKey != "<redacted>" || r.Profiles[0].ShortID != "<redacted>" {
		t.Errorf("profile secrets not masked: %+v", r.Profiles[0])
	}
	if r.Profiles[0].Address != "server.example.com" || r.Profiles[0].Port != 443 || r.Profiles[0].SNI != "www.microsoft.com" {
		t.Errorf("non-secret profile fields lost: %+v", r.Profiles[0])
	}
	if r.Profiles[1].User != "<redacted>" || r.Profiles[1].Password != "<redacted>" {
		t.Errorf("naive credentials not masked: %+v", r.Profiles[1])
	}
	if r.Profiles[1].Address != "naive.example.com" || r.Profiles[1].Port != 443 {
		t.Errorf("non-secret naive profile fields lost: %+v", r.Profiles[1])
	}
	if r.Subscription.URL != "<redacted>" || r.PrimarySource.URL != "<redacted>" {
		t.Errorf("URLs not masked: %q %q", r.Subscription.URL, r.PrimarySource.URL)
	}
	if r.WGTransport.XraySecretKey != "<redacted>" || r.WGTransport.PSK != "<redacted>" {
		t.Errorf("WG keys not masked: %+v", r.WGTransport)
	}
	if r.DNS.DoH[0].URL != "https://dns.example.com/<redacted>" {
		t.Errorf("DoH path not masked: %q", r.DNS.DoH[0].URL)
	}
	b, _ := json.Marshal((&Config{}).Redacted())
	if strings.Contains(string(b), "<redacted>") {
		t.Error("empty config produced a <redacted> token")
	}
}

func TestAdaptiveRouteConfig_EffectiveOKTTL(t *testing.T) {
	cases := []struct {
		hours int
		want  time.Duration
	}{
		{0, DefaultOKTTLHours * time.Hour},
		{-1, DefaultOKTTLHours * time.Hour},
		{12, 12 * time.Hour},
		{1, time.Hour},
	}
	for _, c := range cases {
		a := AdaptiveRouteConfig{OKTTLHours: c.hours}
		if got := a.EffectiveOKTTL(); got != c.want {
			t.Errorf("EffectiveOKTTL with OKTTLHours=%d = %v, want %v", c.hours, got, c.want)
		}
	}
}

func TestAdaptiveRouteConfig_EffectiveBlockThreshold(t *testing.T) {
	cases := []struct {
		threshold int
		want      int
	}{
		{0, DefaultBlockThreshold}, // unset -> default
		{8, 8},
		{1, 1},
		{-1, -1}, // negative is returned as-is -- a real "disabled" state, not garbage
	}
	for _, c := range cases {
		a := AdaptiveRouteConfig{BlockThreshold: c.threshold}
		if got := a.EffectiveBlockThreshold(); got != c.want {
			t.Errorf("EffectiveBlockThreshold with BlockThreshold=%d = %d, want %d", c.threshold, got, c.want)
		}
	}
}

func TestAdaptiveRouteConfig_EffectiveKnownRangeMinPrefixBits(t *testing.T) {
	cases := []struct {
		bits int
		want int
	}{
		{0, DefaultKnownRangeMinPrefixBits}, // unset -> default (18)
		{24, 24},                            // narrower cap
		{16, 16},                            // wider cap
		{32, 32},
		{1, 1},
	}
	for _, c := range cases {
		a := AdaptiveRouteConfig{KnownRangeMaxWidthBits: c.bits}
		if got := a.EffectiveKnownRangeMinPrefixBits(); got != c.want {
			t.Errorf("EffectiveKnownRangeMinPrefixBits with KnownRangeMaxWidthBits=%d = %d, want %d", c.bits, got, c.want)
		}
	}
}

// TestAWGAddressList_UnmarshalJSON_AcceptsBothShapes is AWG-02's
// backward-compatibility test: AmneziaWGParams.Address changed from a
// plain string to AWGAddressList ([]string) so a dual-stack address can
// be stored as two real entries instead of one comma-joined string. A
// config.json saved by a build from before this fix has "address" as a
// single JSON string, not an array -- UnmarshalJSON must keep loading
// that correctly (comma-split, same as a fresh dual-stack parse would
// produce) rather than failing to parse the whole file.
func TestAWGAddressList_UnmarshalJSON_AcceptsBothShapes(t *testing.T) {
	cases := []struct {
		name string
		json string
		want []string
	}{
		{"array (current format)", `["10.8.1.2/32","fd00::2/128"]`, []string{"10.8.1.2/32", "fd00::2/128"}},
		{"single string (pre-fix format)", `"10.8.1.2/32"`, []string{"10.8.1.2/32"}},
		{"comma-joined string (pre-fix dual-stack)", `"10.8.1.2/32, fd00::2/128"`, []string{"10.8.1.2/32", "fd00::2/128"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got AWGAddressList
			if err := json.Unmarshal([]byte(c.json), &got); err != nil {
				t.Fatalf("Unmarshal(%s): %v", c.json, err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for i := range c.want {
				if got[i] != c.want[i] {
					t.Errorf("got[%d] = %q, want %q", i, got[i], c.want[i])
				}
			}
		})
	}
}

// TestAmneziaWGParams_UnmarshalJSON_LoadsPreFixConfig confirms the whole
// struct (not just the isolated type) round-trips a real pre-fix
// config.json fragment -- the concrete scenario this compatibility
// shim exists for.
func TestAmneziaWGParams_UnmarshalJSON_LoadsPreFixConfig(t *testing.T) {
	data := `{"private_key":"AAAA=","address":"10.8.1.2/32","peer_public_key":"BBBB="}`
	var a AmneziaWGParams
	if err := json.Unmarshal([]byte(data), &a); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(a.Address) != 1 || a.Address[0] != "10.8.1.2/32" {
		t.Errorf("Address = %v, want [10.8.1.2/32]", a.Address)
	}
}

// validAWGProfile is a minimal amneziawg Profile that passes Validate --
// shared by the AWG-03 DNS-validation cases below so each only needs to
// mutate the one field it's testing.
func validAWGProfile() Profile {
	return Profile{
		Protocol: "amneziawg",
		Address:  "awg.example.com",
		Port:     443,
		AWG: &AmneziaWGParams{
			PrivateKey:    "AAAA=",
			PeerPublicKey: "BBBB=",
		},
	}
}

// TestProfileValidate_AmneziaWGDNS is AWG-03's regression test: real
// Xray-core (proxy/wireguard/client.go's NewClient) feeds every DNS
// entry straight into netip.MustParseAddr with no validation of its
// own -- a bad entry panics the *entire* xray process, not just this
// connection, the moment the profile is actually used. Validate must
// catch this before the profile is ever saved.
func TestProfileValidate_AmneziaWGDNS(t *testing.T) {
	cases := []struct {
		name    string
		dns     []string
		wantErr bool
	}{
		{"no dns is valid (Xray falls back to its own default resolvers)", nil, false},
		{"a plain IPv4 is valid", []string{"8.8.8.8"}, false},
		{"a plain IPv6 is valid", []string{"2606:4700:4700::1111"}, false},
		{"multiple valid addresses", []string{"8.8.8.8", "8.8.4.4"}, false},
		{`"local" is gone from upstream: every core we install refuses it`, []string{"local"}, true},
		{"a hostname is not a valid netip.Addr -- the exact AWG-03 crash", []string{"dns.google"}, true},
		{"an empty string is not a valid address", []string{""}, true},
		{"a CIDR is not a bare address", []string{"8.8.8.8/32"}, true},
		{"one bad entry alongside good ones must still fail", []string{"8.8.8.8", "not-an-ip"}, true},
		{`"local" next to a real address`, []string{"local", "8.8.8.8"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := validAWGProfile()
			p.AWG.DNS = c.dns
			err := p.Validate()
			if c.wantErr && err == nil {
				t.Errorf("DNS = %v: expected an error, got nil", c.dns)
			}
			if !c.wantErr && err != nil {
				t.Errorf("DNS = %v: unexpected error: %v", c.dns, err)
			}
		})
	}
}

// TestProfileValidate_AmneziaWGJunk is AWG-04's regression test: the
// AmneziaWG fork (kuzzrus/amneziawg-go@58a3db1, device/uapi.go) parses
// jc/jmin/jmax independently via strconv.ParseUint with no
// cross-validation, and device/noise-protocol.go's JunkPackets() computes
// `min+fastrandn(max-min)` -- a Jmin > Jmax underflows the unsigned
// subtraction to near 2^32, allocating a multi-gigabyte buffer per junk
// packet and OOM-crashing xray. Validate must catch this before the
// profile is ever saved. jmin == jmax is deliberately NOT rejected: the
// fork's fastrandn is runtime.fastrandn (go:linkname'd), whose real
// implementation is `uint32(uint64(fastrand())*uint64(n)>>32)` --
// fastrandn(0) is a safe 0, not a crash, only fastrandn of a *wrapped*
// huge n (n > 0 from the underflow) is dangerous.
func TestProfileValidate_AmneziaWGJunk(t *testing.T) {
	cases := []struct {
		name    string
		jc      string
		jmin    string
		jmax    string
		wantErr bool
	}{
		{"no jc/jmin/jmax is valid", "", "", "", false},
		{"jc alone, valid number, is valid", "4", "", "", false},
		{"jc alone, non-numeric, is invalid", "abc", "", "", true},
		{"jc alone, negative, is invalid", "-1", "", "", true},
		{"jmin < jmax is valid", "", "40", "70", false},
		{"jmin == jmax is valid -- fastrandn(0) is a safe 0, not a crash", "", "50", "50", false},
		{"jmin > jmax is invalid -- the exact AWG-04 underflow", "", "70", "40", true},
		{"jmin set without jmax is invalid", "", "40", "", true},
		{"jmax set without jmin is invalid", "", "", "70", true},
		{"jmin non-numeric is invalid", "", "abc", "70", true},
		{"jmax non-numeric is invalid", "", "40", "abc", true},
		{"jmin/jmax beyond uint32 range is invalid", "", "99999999999", "99999999999", true},
		// jmin <= jmax is not all: the fork builds jc packets of up to jmax bytes
		// in memory before it sends the first, at every handshake.
		{"the most junk packets the protocol has", "128", "40", "70", false},
		{"more junk packets than the protocol has", "129", "40", "70", true},
		{"140 MB of junk ahead of a handshake", "100000", "1400", "1400", true},
		{"a junk packet as long as a UDP datagram can be", "4", "65507", "65507", false},
		{"a junk packet no datagram can carry", "4", "40", "65508", true},
		{"three gigabytes for one junk packet", "1", "3000000000", "3000000000", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := validAWGProfile()
			p.AWG.Jc = c.jc
			p.AWG.Jmin = c.jmin
			p.AWG.Jmax = c.jmax
			err := p.Validate()
			if c.wantErr && err == nil {
				t.Errorf("jc/jmin/jmax = %q/%q/%q: expected an error, got nil", c.jc, c.jmin, c.jmax)
			}
			if !c.wantErr && err != nil {
				t.Errorf("jc/jmin/jmax = %q/%q/%q: unexpected error: %v", c.jc, c.jmin, c.jmax, err)
			}
		})
	}
}

// A download stream without an address, or of another transport than XHTTP, is one
// that xray loads and then panics on at the first connection.
func TestProfileValidate_XHTTPDownloadStream(t *testing.T) {
	for _, c := range []struct {
		name    string
		extra   string
		wantErr string // "" = valid
	}{
		{"no download stream", `{"xmux":{"maxConcurrency":"16-32"}}`, ""},
		{"a whole one", `{"downloadSettings":{"address":"d.example.com","port":443,"network":"xhttp","security":"tls"}}`, ""},
		{"the old name of the transport, and method instead of network", `{"downloadSettings":{"address":"1.2.3.4","port":443,"method":"SplitHTTP"}}`, ""},
		{"null is none", `{"downloadSettings":null}`, ""},
		{"not an object is xray's to refuse", `{"downloadSettings":"nonsense"}`, ""},
		{"no address", `{"downloadSettings":{"network":"xhttp","port":443}}`, "no address"},
		{"an empty address", `{"downloadSettings":{"address":"","network":"xhttp","port":443}}`, "no address"},
		{"no transport named: raw", `{"downloadSettings":{"address":"d.example.com","port":443}}`, "must be xhttp"},
		{"another transport", `{"downloadSettings":{"address":"d.example.com","port":443,"network":"ws"}}`, "must be xhttp"},
		{"method wins over network, as in xray", `{"downloadSettings":{"address":"d.example.com","network":"xhttp","method":"grpc"}}`, "must be xhttp"},
		{"the one inside a nested extra is the one read", `{"extra":{"downloadSettings":{"port":443}},"downloadSettings":{"address":"d.example.com","network":"xhttp"}}`, "no address"},
		{"and what stands beside a nested extra is not", `{"extra":{},"downloadSettings":{"port":443}}`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := Profile{UUID: "a", Address: "x.example.com", Port: 443, Network: "xhttp", Security: "none", Path: "/x", XHTTPExtra: json.RawMessage(c.extra)}
			err := p.Validate()
			if c.wantErr == "" && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Errorf("error = %v, want one about %q", err, c.wantErr)
			}
			// the blob only reaches xray with XHTTP
			p.Network = "tcp"
			if err := p.Validate(); err != nil {
				t.Errorf("over tcp, where extra is not used: %v", err)
			}
		})
	}
}

// The lengths in I1-I5 go to the fork as written, and it allocates the packet
// for their sum at the first handshake: a negative one panics xray, a huge one
// takes the router's memory. The rest of the notation is the fork's to refuse.
func TestProfileValidate_AmneziaWGSignaturePackets(t *testing.T) {
	for _, c := range []struct {
		name    string
		spec    string
		wantErr bool
	}{
		{"none", "", false},
		{"bytes, a timestamp and random fill", "<b 0x084481800001000300000000><t><r 16><rc 8><rd 4>", false},
		{"text around the tags", "  <r 10> and <rd 2>", false},
		{"a tag the fork does not know is the fork's to refuse", "<zz 5>", false},
		{"a negative length", "<r -1>", true},
		{"a negative length after a good tag", "<b 0xdead><rc -4>", true},
		{"a length that is not a number", "<rd ten>", true},
		{"a length that is missing", "<r>", true},
		{"two gigabytes of random bytes", "<r 2000000000>", true},
		{"lengths that only together pass a datagram", "<r 40000><rc 40000>", true},
		{"lengths that overflow an int when added", "<r 9223372036854775807><r 9223372036854775807>", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			for i, set := range []func(*AmneziaWGParams, string){
				func(a *AmneziaWGParams, v string) { a.I1 = v },
				func(a *AmneziaWGParams, v string) { a.I5 = v },
			} {
				p := validAWGProfile()
				set(p.AWG, c.spec)
				if err := p.Validate(); (err != nil) != c.wantErr {
					t.Errorf("setter %d, %q: error = %v, want an error: %v", i, c.spec, err, c.wantErr)
				}
			}
		})
	}
}

// Each AmneziaWG setting is one line of the fork's UAPI: a line break in a value
// would end it and start a command of its own.
func TestProfileValidate_AmneziaWGLineBreaks(t *testing.T) {
	p := validAWGProfile()
	for key := range p.AWG.tunables() {
		if key == "" {
			t.Fatal("a setting without a key")
		}
	}
	for name, set := range map[string]func(*AmneziaWGParams, string){
		"h1":             func(a *AmneziaWGParams, v string) { a.H1 = v },
		"i3":             func(a *AmneziaWGParams, v string) { a.I3 = v },
		"randomTrailers": func(a *AmneziaWGParams, v string) { a.RandomTrailers = v },
	} {
		for _, v := range []string{"1\nprivate_key=00", "1\r", "\n"} {
			p := validAWGProfile()
			set(p.AWG, v)
			if err := p.Validate(); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s = %q: error = %v, want one that names it", name, v, err)
			}
		}
	}
}

// TestRedacted_RCIToken: the RCI token carries administrator rights on
// the router; diag's redacted config must not show it.
func TestRedacted_RCIToken(t *testing.T) {
	c := Default()
	c.RCI = RCIConfig{Enabled: true, Token: "4RZVZobf1GUbarwNL0irYboZut05Aqpby8y"}
	r := c.Redacted()
	if r.RCI.Token != "<redacted>" {
		t.Errorf("redacted RCI token = %q", r.RCI.Token)
	}
	if c.RCI.Token != "4RZVZobf1GUbarwNL0irYboZut05Aqpby8y" {
		t.Error("Redacted changed the original config")
	}
}

func TestValidRCIToken(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"4RZVZobf1GUbarwNL0irYboZut05Aqpby8yCNQ9qUz0dCo6xo", true}, // shape of a real KeeneticOS 5.2 token
		{"abc+/=_.-DEF0123456789", true},
		{"", false},
		{"short-token", false},
		{"two words token here 123", false},
		{"токен-на-кириллице-длинный", false},
		{strings.Repeat("a", 513), false},
	} {
		if got := ValidRCIToken(tc.in); got != tc.ok {
			t.Errorf("ValidRCIToken(%q) = %v, want %v", tc.in, got, tc.ok)
		}
	}
}
