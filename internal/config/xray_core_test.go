package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// coreCheckConfig is one shape of xray config this package emits, named for use
// with `go test -run TestGeneratedConfigsPassCoreTest/<name>`.
type coreCheckConfig struct {
	name string
	opts XrayConfigOptions
	// lacks is what the core under test does not have of it, "" for a config it
	// must accept. One that lacks something must refuse the config.
	lacks string
}

// coreCheckConfigs returns every shape of config GenerateXrayConfig can emit
// that the core must accept: each transport over each security, the flow, the
// header, AmneziaWG and the naive sidecar outbounds, and the production inbound
// set (socks + http + wireguard + tun + dokodemo-door). The lite xray-core
// build is cut down to exactly this list, so it is what its workflows check;
// for the superlite one see superliteCheckConfigs.
func coreCheckConfigs(t *testing.T) []coreCheckConfig {
	t.Helper()
	wgSecret, _, err := GenerateWGKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerPub, err := GenerateWGKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GenerateWGPSK()
	if err != nil {
		t.Fatal(err)
	}
	// a REALITY public key is 32 bytes of base64url without padding
	const realityKey = "sn7zfb64HrkjCHh_Nrl2bTFQtWzEZMKTSPcoKV0HP_w"

	// The full inbound set the daemon can run next to one outbound.
	prod := func(p Profile) XrayConfigOptions {
		return XrayConfigOptions{
			SOCKSPort: 1080, HTTPPort: 1081, ListenHost: "0.0.0.0", Outbound: p,
			WG: &WGInboundOptions{ListenHost: "0.0.0.0", Port: 51821, SecretKey: wgSecret,
				PeerPublicKey: peerPub, PeerPSK: psk, MTU: 1280},
			Tun:         &TunInboundOptions{Name: "opkgtun0", MTU: 1500},
			Transparent: &TransparentOptions{Port: 12345},
		}
	}
	// xray refuses a vless outbound without TLS/REALITY to a public address,
	// so the plain-tcp shapes point at a private one.
	private := func(p Profile) Profile { p.Address = "10.0.0.2"; return p }
	with := func(f func(p *Profile)) Profile { p := validProfile(); f(&p); return p }
	reality := func(p *Profile) {
		p.Security, p.PublicKey, p.ShortID, p.SNI, p.Fingerprint = "reality", realityKey, "abcd1234", "www.example.com", "chrome"
	}

	minimal := XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, Outbound: validProfile(), AccessLog: true}
	minimal.Outbound = private(minimal.Outbound)
	naive := prod(Profile{Protocol: "naive", Remark: "Naive", Address: "n.example.com", Port: 8443, User: "alice", Password: "s3cret"})
	naive.SidecarSOCKS = 20808

	smallRAM := prod(with(func(p *Profile) { reality(p); p.Network, p.Path = "xhttp", "/x" }))
	smallRAM.SmallRAM = true

	xhttpTLS := func(p *Profile) {
		p.Network, p.Security, p.SNI, p.Path, p.Host, p.Mode = "xhttp", "tls", "cdn.example.com", "/xhttp", "cdn.example.com", "stream-up"
	}
	h3Download := json.RawMessage(`{"downloadSettings":{"address":"d.example.com","port":443,"network":"xhttp","security":"tls",` +
		`"tlsSettings":{"serverName":"d.example.com","alpn":["h3"]},"xhttpSettings":{"path":"/xhttp"}}}`)
	// written as other programs may write it: the case of "security" is free
	echDownload := json.RawMessage(`{"downloadSettings":{"address":"d.example.com","port":443,"network":"xhttp","security":"TLS",` +
		`"tlsSettings":{"serverName":"d.example.com","echConfigList":"https://1.1.1.1/dns-query"},"xhttpSettings":{"path":"/xhttp"}}}`)

	smallRAMDownload := prod(with(xhttpTLS))
	smallRAMDownload.Outbound.XHTTPExtra = json.RawMessage(strings.Replace(string(h3Download), "h3", "h2", 1))
	smallRAMDownload.SmallRAM = true

	shape := func(name string, opts XrayConfigOptions) coreCheckConfig {
		return coreCheckConfig{name: name, opts: opts}
	}
	return []coreCheckConfig{
		shape("tcp-none", prod(private(validProfile()))),
		shape("tcp-http-header", prod(private(with(func(p *Profile) { p.HeaderType = "http" })))),
		shape("tcp-reality-vision", prod(with(func(p *Profile) { reality(p); p.Network, p.Flow = "tcp", "xtls-rprx-vision" }))),
		shape("tcp-tls-alpn", prod(with(func(p *Profile) {
			p.Network, p.Security, p.SNI, p.Fingerprint, p.ALPN = "tcp", "tls", "cdn.example.com", "chrome", []string{"h2", "http/1.1"}
		}))),
		shape("ws-tls", prod(with(func(p *Profile) {
			p.Network, p.Security, p.SNI, p.Path, p.Host, p.Fingerprint = "ws", "tls", "cdn.example.com", "/ws", "cdn.example.com", "chrome"
		}))),
		shape("xhttp-tls", prod(with(xhttpTLS))),
		shape("xhttp-tls-h3", prod(with(func(p *Profile) { xhttpTLS(p); p.ALPN = []string{"h3"} }))),
		shape("xhttp-tls-h3-h2", prod(with(func(p *Profile) { xhttpTLS(p); p.ALPN = []string{"h3", "h2"} }))),
		shape("xhttp-tls-h3-download", prod(with(func(p *Profile) { xhttpTLS(p); p.XHTTPExtra = h3Download }))),
		shape("xhttp-tls-ech-download", prod(with(func(p *Profile) { xhttpTLS(p); p.XHTTPExtra = echDownload }))),
		shape("xhttp-reality", prod(with(func(p *Profile) { reality(p); p.Network, p.Path, p.Mode = "xhttp", "/x", "auto" }))),
		shape("xhttp-reality-small-ram", smallRAM),
		shape("xhttp-tls-download-small-ram", smallRAMDownload),
		shape("grpc-reality", prod(with(func(p *Profile) { reality(p); p.Network, p.ServiceName = "grpc", "grpcsvc" }))),
		shape("amneziawg", prod(Profile{
			Protocol: "amneziawg", Remark: "AWG", Address: "awg.example.com", Port: 443,
			AWG: &AmneziaWGParams{
				PrivateKey: wgSecret, Address: AWGAddressList{"10.8.1.2/32"}, DNS: []string{"8.8.8.8", "8.8.4.4"},
				PeerPublicKey: peerPub, PresharedKey: psk, AllowedIPs: []string{"0.0.0.0/0", "::/0"}, PersistentKeepalive: 25,
				Jc: "4", Jmin: "40", Jmax: "70", H1: "1000000001-1000000010", RandomTrailers: "on", DisableCookies: "on",
			},
		})),
		shape("naive-sidecar", naive),
		shape("minimal-socks-http", minimal),
	}
}

// superliteCheckConfigs is the same list for the superlite build, which has no
// tun inbound: every shape without it, where what SuperliteLacks says must be
// refused, and one with it that must be too.
func superliteCheckConfigs(all []coreCheckConfig) []coreCheckConfig {
	var out []coreCheckConfig
	for _, c := range all {
		c.opts.Tun = nil
		c.lacks = c.opts.Outbound.SuperliteLacks()
		out = append(out, c)
	}
	tun := all[0] // tcp-none, which it does run
	tun.name, tun.lacks = "tun-inbound", "the TUN transport"
	return append(out, tun)
}

// TestGeneratedConfigsPassCoreTest runs every shape of config we generate
// through a real xray binary's `run -test` (which loads the config and builds
// the whole instance without starting it). It is skipped unless
// KEENETIC_XRAY_CORE_BIN names a binary: the lite core workflows set it, so a
// cut that breaks something we emit -- or an upstream change that does -- fails
// there instead of on a router. KEENETIC_XRAY_CORE_RUNNER (e.g.
// "qemu-mipsel-static") prefixes the command for a foreign architecture.
// KEENETIC_XRAY_CORE_FLAVOR=superlite says that the binary is that build, which
// must take what it can carry and refuse the rest.
// KEENETIC_XRAY_CORE_SKIP lists shapes (comma-separated names of the subtests
// below) that a core is KNOWN to fail on this architecture for a reason that is
// not ours; they are reported as skipped, loudly, not hidden. A name that is not
// a shape is an error, so a typo or a renamed shape cannot skip nothing quietly.
func TestGeneratedConfigsPassCoreTest(t *testing.T) {
	bin := os.Getenv("KEENETIC_XRAY_CORE_BIN")
	if bin == "" {
		t.Skip("KEENETIC_XRAY_CORE_BIN not set: this checks the configs against a real xray binary")
	}
	runner := strings.Fields(os.Getenv("KEENETIC_XRAY_CORE_RUNNER"))

	configs := coreCheckConfigs(t)
	if coreUnderTestIsSuperlite(t) {
		configs = superliteCheckConfigs(configs)
	}
	names := make([]string, len(configs))
	for i, c := range configs {
		names[i] = c.name
	}
	skip, err := parseCoreSkip(os.Getenv("KEENETIC_XRAY_CORE_SKIP"), names)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range configs {
		t.Run(c.name, func(t *testing.T) {
			if skip[c.name] {
				t.Skipf("%s is in KEENETIC_XRAY_CORE_SKIP: a known failure of this core on this architecture, not a result", c.name)
			}
			data, err := GenerateXrayConfig(c.opts)
			if err != nil {
				t.Fatalf("GenerateXrayConfig: %v", err)
			}
			cfg := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfg, data, 0o600); err != nil {
				t.Fatal(err)
			}

			name, args := bin, []string{"run", "-test", "-c", cfg}
			if len(runner) > 0 {
				name, args = runner[0], append(append([]string{}, runner[1:]...), append([]string{bin}, args...)...)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			accepted := err == nil && bytes.Contains(out, []byte("Configuration OK"))
			switch {
			case c.lacks == "" && !accepted:
				t.Fatalf("xray run -test rejected the config (%v):\n%s\n--- config:\n%s", err, out, data)
			case c.lacks != "" && accepted:
				t.Fatalf("this core has no %s but took the config: it would start and carry nothing\n%s\n--- config:\n%s", c.lacks, out, data)
			case c.lacks != "" && !bytes.Contains(out, []byte("Failed to start")):
				t.Fatalf("this core has no %s, but it did not refuse the config, it broke on it (%v):\n%s", c.lacks, err, out)
			}
		})
	}
}

// coreUnderTestIsSuperlite reads KEENETIC_XRAY_CORE_FLAVOR.
func coreUnderTestIsSuperlite(t *testing.T) bool {
	t.Helper()
	switch f := os.Getenv("KEENETIC_XRAY_CORE_FLAVOR"); f {
	case "", "full", "lite":
		return false
	case "superlite":
		return true
	default:
		t.Fatalf("KEENETIC_XRAY_CORE_FLAVOR=%q: want full, lite or superlite", f)
		return false
	}
}

func TestSuperliteLacks(t *testing.T) {
	want := map[string]string{
		"ws-tls": "WebSocket", "grpc-reality": "gRPC", "amneziawg": "AmneziaWG",
		"xhttp-tls-h3": "XHTTP/3 (alpn h3)", "xhttp-tls-h3-download": "XHTTP/3 (alpn h3)",
		"xhttp-tls-ech-download": SuperliteNoECH,
	}
	for _, c := range coreCheckConfigs(t) {
		if got := c.opts.Outbound.SuperliteLacks(); got != want[c.name] {
			t.Errorf("%s: SuperliteLacks = %q, want %q", c.name, got, want[c.name])
		}
	}
	// A hand-written or imported config may name the protocol that "" stands for.
	for network, want := range map[string]string{"ws": "WebSocket", "grpc": "gRPC", "tcp": ""} {
		named := Profile{Protocol: "vless", Network: network}
		if got := named.SuperliteLacks(); got != want {
			t.Errorf(`protocol "vless" over %s: SuperliteLacks = %q, want %q`, network, got, want)
		}
	}
	// not TLS, so no ALPN of ours: REALITY speaks HTTP/2 whatever the link says
	p := Profile{Network: "xhttp", Security: "reality", ALPN: []string{"h3"}}
	if got := p.SuperliteLacks(); got != "" {
		t.Errorf("xhttp over reality with alpn h3: SuperliteLacks = %q, want none", got)
	}
	for download, want := range map[string]string{
		`"nonsense"`: "",
		`{"security":"TLS","tlsSettings":{"alpn":["h3"]}}`:                               superliteNoH3,
		`{"security":"tls","tlsSettings":{"alpn":"h3"}}`:                                 superliteNoH3, // xray takes a string for a list
		`{"security":"tls","tlsSettings":{"alpn":"h3,h2"}}`:                              "",
		`{"security":"none","tlsSettings":{"alpn":["h3"]}}`:                              "", // not used without TLS
		`{"security":"tls","tlsSettings":{"echConfigList":"udp://1.1.1.1"}}`:             SuperliteNoECH,
		`{"security":"tls","tlsSettings":{"echConfigList":"x.example+udp://1.1.1.1"}}`:   SuperliteNoECH,
		`{"security":"tls","tlsSettings":{"echConfigList":"AEX+DQBBpQAgACB/example=="}}`: "", // a ready one needs no look-up
	} {
		p = Profile{Network: "xhttp", Security: "tls", XHTTPExtra: json.RawMessage(`{"downloadSettings":` + download + `}`)}
		if got := p.SuperliteLacks(); got != want {
			t.Errorf("downloadSettings %s: SuperliteLacks = %q, want %q", download, got, want)
		}
	}
	// An "extra" inside `extra` is the one xray reads, and what stands beside it is not.
	h3, h2 := `{"security":"tls","tlsSettings":{"alpn":["h3"]}}`, `{"security":"tls","tlsSettings":{"alpn":["h2"]}}`
	for extra, want := range map[string]string{
		`{"extra":{"downloadSettings":` + h3 + `}}`:                               superliteNoH3,
		`{"extra":{"downloadSettings":` + h2 + `},"downloadSettings":` + h3 + `}`: "",
		`{"extra":{},"downloadSettings":` + h3 + `}`:                              "",
		`{"extra":null,"downloadSettings":` + h3 + `}`:                            "",
		`{"downloadSettings":null}`:                                               "",
	} {
		p = Profile{Network: "xhttp", Security: "tls", XHTTPExtra: json.RawMessage(extra)}
		if got := p.SuperliteLacks(); got != want {
			t.Errorf("extra %s: SuperliteLacks = %q, want %q", extra, got, want)
		}
	}
}

func TestSuperliteBlocker(t *testing.T) {
	tcp, ws := validProfile(), validProfile()
	tcp.Remark, ws.Remark, ws.Network = "tcp", "cdn", "ws"
	cfg := Default()
	cfg.Profiles = []Profile{tcp, ws, tcp}
	check := func(when, wantLacks, wantProfile string) {
		t.Helper()
		if lacks, profile := cfg.SuperliteBlocker(); lacks != wantLacks || profile != wantProfile {
			t.Errorf("%s: SuperliteBlocker = %q, %q, want %q, %q", when, lacks, profile, wantLacks, wantProfile)
		}
	}

	cfg.PrimaryIndex, cfg.BackupIndex = 0, 2
	check("a ws profile that is not active", "", "")
	cfg.BackupIndex = 1
	check("a ws backup", "WebSocket", "cdn")
	cfg.PrimaryIndex, cfg.BackupIndex = -1, -1
	check("nothing configured", "", "")
	cfg.WGTransport.Enabled = true
	check("the WireGuard transport", "", "")
	cfg.TunTransport.Enabled = true
	check("the TUN transport", SuperliteNoTun, "")
}

// parseCoreSkip reads the KEENETIC_XRAY_CORE_SKIP list and checks every name
// against the shapes that exist.
func parseCoreSkip(list string, shapes []string) (map[string]bool, error) {
	known := map[string]bool{}
	for _, s := range shapes {
		known[s] = true
	}
	skip := map[string]bool{}
	for _, n := range strings.Split(list, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if !known[n] {
			return nil, fmt.Errorf("KEENETIC_XRAY_CORE_SKIP names %q, which is not one of the shapes %v", n, shapes)
		}
		skip[n] = true
	}
	return skip, nil
}

func TestParseCoreSkip(t *testing.T) {
	shapes := []string{"a", "b", "c"}
	got, err := parseCoreSkip(" a , c,,", shapes)
	if err != nil || len(got) != 2 || !got["a"] || !got["c"] || got["b"] {
		t.Errorf("parseCoreSkip = %v, %v, want {a, c}", got, err)
	}
	if got, err := parseCoreSkip("", shapes); err != nil || len(got) != 0 {
		t.Errorf("an empty list = %v, %v, want nothing skipped", got, err)
	}
	if _, err := parseCoreSkip("a,typo", shapes); err == nil || !strings.Contains(err.Error(), "typo") {
		t.Errorf("err = %v, want the unknown name reported", err)
	}
}

// The check above is only worth something while its list covers what the
// generator can emit: a transport added to buildStreamSettings and left off the
// list would ship in a lite core nobody tested with it.
func TestCoreCheckConfigs_CoverTheGenerator(t *testing.T) {
	networks, securities := map[string]bool{}, map[string]bool{}
	outbounds, inbounds := map[string]bool{}, map[string]bool{}
	var vision, header, accessLog bool

	for _, c := range coreCheckConfigs(t) {
		data, err := GenerateXrayConfig(c.opts)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var cfg struct {
			Inbounds  []struct{ Protocol string }
			Outbounds []struct {
				Protocol       string
				Tag            string
				Settings       json.RawMessage
				StreamSettings struct {
					Network     string
					Security    string
					TCPSettings json.RawMessage `json:"tcpSettings"`
				}
			}
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, in := range cfg.Inbounds {
			inbounds[in.Protocol] = true
		}
		for _, out := range cfg.Outbounds {
			outbounds[out.Protocol] = true
			if out.Tag != "proxy" {
				continue
			}
			if out.StreamSettings.Network != "" {
				networks[out.StreamSettings.Network] = true
				securities[out.StreamSettings.Security] = true
			}
			vision = vision || bytes.Contains(out.Settings, []byte("xtls-rprx-vision"))
			header = header || len(out.StreamSettings.TCPSettings) > 0
		}
		accessLog = accessLog || c.opts.AccessLog
	}

	for _, want := range []struct {
		what string
		have map[string]bool
		need []string
	}{
		{"networks", networks, []string{"tcp", "ws", "grpc", "xhttp"}},
		{"securities", securities, []string{"none", "tls", "reality"}},
		{"outbound protocols", outbounds, []string{"vless", "wireguard", "socks", "freedom"}},
		{"inbound protocols", inbounds, []string{"socks", "http", "wireguard", "tun", "dokodemo-door"}},
	} {
		for _, n := range want.need {
			if !want.have[n] {
				t.Errorf("the core check has no config with %s %q", want.what, n)
			}
		}
	}
	if !vision || !header || !accessLog {
		t.Errorf("the core check lacks a config with the vision flow (%v), a tcp header (%v) or the access log (%v)", vision, header, accessLog)
	}
}
