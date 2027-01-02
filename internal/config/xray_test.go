package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGenerateXrayConfig_TCPNone(t *testing.T) {
	p := validProfile() // tcp / none
	data, err := GenerateXrayConfig(XrayConfigOptions{
		SOCKSPort: 1080,
		HTTPPort:  1081,
		Outbound:  p,
	})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("generated config is not valid JSON: %v\n%s", err, data)
	}

	inbounds, ok := decoded["inbounds"].([]any)
	if !ok || len(inbounds) != 2 {
		t.Fatalf("expected 2 inbounds (socks+http), got %#v", decoded["inbounds"])
	}

	outbounds, ok := decoded["outbounds"].([]any)
	if !ok || len(outbounds) != 2 {
		t.Fatalf("expected 2 outbounds (proxy, direct), got %#v", decoded["outbounds"])
	}
	first := outbounds[0].(map[string]any)
	if first["tag"] != "proxy" || first["protocol"] != "vless" {
		t.Errorf("first outbound = %#v, want tag=proxy protocol=vless", first)
	}

	settings := first["settings"].(map[string]any)
	want := map[string]any{"address": p.Address, "port": float64(p.Port), "id": p.UUID, "encryption": "none"}
	if !reflect.DeepEqual(settings, want) {
		t.Errorf("vless settings = %#v, want the flat form %#v", settings, want)
	}

	// routing must be absent: no geodata, first outbound is the implicit default.
	if _, present := decoded["routing"]; present {
		t.Errorf("expected no routing block, got %#v", decoded["routing"])
	}
}

func TestGenerateXrayConfig_WSTLS(t *testing.T) {
	p := validProfile()
	p.Network = "ws"
	p.Security = "tls"
	p.SNI = "cdn.example.com"
	p.Path = "/ws"
	p.Host = "cdn.example.com"

	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	outbound := decoded["outbounds"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)

	if stream["network"] != "ws" || stream["security"] != "tls" {
		t.Errorf("stream = %#v, want network=ws security=tls", stream)
	}
	tlsSettings := stream["tlsSettings"].(map[string]any)
	if tlsSettings["serverName"] != "cdn.example.com" {
		t.Errorf("tlsSettings.serverName = %v, want cdn.example.com", tlsSettings["serverName"])
	}
	wsSettings := stream["wsSettings"].(map[string]any)
	if wsSettings["path"] != "/ws" {
		t.Errorf("wsSettings.path = %v, want /ws", wsSettings["path"])
	}
	// The Host goes in the independent "host" key; headers.Host is
	// deprecated upstream (xray-core warns, and will drop it).
	if wsSettings["host"] != "cdn.example.com" {
		t.Errorf("wsSettings.host = %v, want cdn.example.com", wsSettings["host"])
	}
	if _, has := wsSettings["headers"]; has {
		t.Errorf("wsSettings.headers = %#v, want it absent (deprecated Host-in-headers form)", wsSettings["headers"])
	}
}

// TestGenerateXrayConfig_WSNoHost: a ws profile without a Host emits neither
// "host" nor "headers" -- xray then falls back to serverName / address.
func TestGenerateXrayConfig_WSNoHost(t *testing.T) {
	p := validProfile()
	p.Network = "ws"
	p.Security = "tls"
	p.SNI = "cdn.example.com"
	p.Path = "/ws"

	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	stream := decoded["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
	wsSettings := stream["wsSettings"].(map[string]any)
	for _, k := range []string{"host", "headers"} {
		if _, has := wsSettings[k]; has {
			t.Errorf("wsSettings.%s present without a profile Host: %#v", k, wsSettings)
		}
	}
}

func TestGenerateXrayConfig_XHTTPTLS(t *testing.T) {
	p := validProfile()
	p.Network = "xhttp"
	p.Security = "tls"
	p.SNI = "cdn.example.com"
	p.Path = "/xhttp"
	p.Host = "cdn.example.com"
	p.Mode = "stream-up"

	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	outbound := decoded["outbounds"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)

	if stream["network"] != "xhttp" || stream["security"] != "tls" {
		t.Errorf("stream = %#v, want network=xhttp security=tls", stream)
	}
	xhttpSettings := stream["xhttpSettings"].(map[string]any)
	if xhttpSettings["path"] != "/xhttp" {
		t.Errorf("xhttpSettings.path = %v, want /xhttp", xhttpSettings["path"])
	}
	if xhttpSettings["host"] != "cdn.example.com" {
		t.Errorf("xhttpSettings.host = %v, want cdn.example.com", xhttpSettings["host"])
	}
	if xhttpSettings["mode"] != "stream-up" {
		t.Errorf("xhttpSettings.mode = %v, want stream-up", xhttpSettings["mode"])
	}
}

func TestGenerateXrayConfig_XHTTPExtraAndModeOverride(t *testing.T) {
	p := validProfile()
	p.Network = "xhttp"
	p.Security = "reality"
	p.SNI = "cdn.example.com"
	p.PublicKey = "pk"
	p.ShortID = "sid"
	p.Path = "/xhttp"
	p.Mode = "auto"
	p.XHTTPExtra = json.RawMessage(`{"xmux":{"maxConcurrency":"16-32","cMaxReuseTimes":"64-128"},"scMaxEachPostBytes":1000000,"xPaddingBytes":"100-1000"}`)

	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p, XHTTPMode: "stream-up"})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	xs := decoded["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["xhttpSettings"].(map[string]any)

	if xs["path"] != "/xhttp" {
		t.Errorf("path = %v", xs["path"])
	}
	if xs["mode"] != "stream-up" {
		t.Errorf("mode = %v, want the XHTTPMode override to beat the profile's auto", xs["mode"])
	}
	if xs["scMaxEachPostBytes"] != float64(1000000) || xs["xPaddingBytes"] != "100-1000" {
		t.Errorf("extra tuning not merged: %#v", xs)
	}
	xmux, ok := xs["xmux"].(map[string]any)
	if !ok || xmux["maxConcurrency"] != "16-32" || xmux["cMaxReuseTimes"] != "64-128" {
		t.Errorf("xmux not merged: %#v", xs["xmux"])
	}
}

// XHTTP keeps little in its buffers on a router with 128 MB of RAM, unless the link
// says how much itself.
func TestGenerateXrayConfig_XHTTPBuffersOfASmallRouter(t *testing.T) {
	const ours = `{"MaxReceiveBufferPerConnection":4194304,"MaxReceiveBufferPerStream":524288}`
	for _, tc := range []struct {
		name, network, extra string
		small                bool
		want                 string
	}{
		{"128 MB", "xhttp", "", true, ours},
		{"128 MB, a link with other settings", "xhttp", `{"xmux":{"maxConcurrency":"8"}}`, true, ours},
		{"128 MB, a link with its own", "xhttp", `{"h2Params":{"MaxReceiveBufferPerStream":1}}`, true, `{"MaxReceiveBufferPerStream":1}`},
		{"more RAM", "xhttp", "", false, "null"},
		{"128 MB, no XHTTP", "tcp", "", true, "null"},
	} {
		p := validProfile()
		p.Network, p.Security, p.SNI, p.PublicKey, p.Path = tc.network, "reality", "cdn.example.com", "pk", "/x"
		if tc.extra != "" {
			p.XHTTPExtra = json.RawMessage(tc.extra)
		}
		data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p, SmallRAM: tc.small})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var cfg struct {
			Outbounds []struct {
				StreamSettings struct {
					XHTTPSettings map[string]any `json:"xhttpSettings"`
				} `json:"streamSettings"`
			}
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(cfg.Outbounds[0].StreamSettings.XHTTPSettings["h2Params"]); string(got) != tc.want {
			t.Errorf("%s: h2Params = %s, want %s", tc.name, got, tc.want)
		}
	}
}

// A link may send the downloads over a connection of its own, with settings of its
// own. That is the one whose buffers fill up.
func TestGenerateXrayConfig_BuffersOfASeparateDownload(t *testing.T) {
	const ours = `{"MaxReceiveBufferPerConnection":4194304,"MaxReceiveBufferPerStream":524288}`
	for _, tc := range []struct {
		name, nested string // the settings of that connection
		small        bool
		want         string
	}{
		{"128 MB", `"xhttpSettings":{"path":"/d"}`, true, `"xhttpSettings":{"h2Params":` + ours + `,"path":"/d"}`},
		{"in its extra", `"xhttpSettings":{"extra":{"noSSEHeader":true},"path":"/d"}`, true,
			`"xhttpSettings":{"extra":{"h2Params":` + ours + `,"noSSEHeader":true},"path":"/d"}`},
		{"by the old name", `"splithttpSettings":{"path":"/d"}`, true, `"splithttpSettings":{"h2Params":` + ours + `,"path":"/d"}`},
		{"with its own", `"xhttpSettings":{"h2Params":{"MaxReceiveBufferPerStream":1}}`, true, `"xhttpSettings":{"h2Params":{"MaxReceiveBufferPerStream":1}}`},
		{"more RAM", `"xhttpSettings":{"path":"/d"}`, false, `"xhttpSettings":{"path":"/d"}`},
	} {
		p := validProfile()
		p.Network, p.Security, p.SNI, p.PublicKey, p.Path = "xhttp", "reality", "cdn.example.com", "pk", "/x"
		p.XHTTPExtra = json.RawMessage(`{"downloadSettings":{"network":"xhttp",` + tc.nested + `}}`)
		stream, err := buildStreamSettings(p, "", tc.small)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		settings := stream["xhttpSettings"].(map[string]any)
		if _, bounded := settings["h2Params"]; bounded != tc.small {
			t.Errorf("%s: the first connection is bounded: %v", tc.name, bounded)
		}
		var got, want any
		b, _ := json.Marshal(settings["downloadSettings"])
		if json.Unmarshal(b, &got) != nil || json.Unmarshal([]byte(`{"network":"xhttp",`+tc.want+`}`), &want) != nil {
			t.Fatal("not JSON")
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %s, want %s", tc.name, b, tc.want)
		}
	}
}

func TestGenerateXrayConfig_GRPCReality(t *testing.T) {
	p := validProfile()
	p.Network = "grpc"
	p.Security = "reality"
	p.PublicKey = "PUBKEY"
	p.ShortID = "SHORTID"
	p.SNI = "www.example.com"
	p.ServiceName = "grpcsvc"

	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	outbound := decoded["outbounds"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)

	if stream["security"] != "reality" {
		t.Errorf("security = %v, want reality", stream["security"])
	}
	reality := stream["realitySettings"].(map[string]any)
	if reality["publicKey"] != "PUBKEY" || reality["shortId"] != "SHORTID" {
		t.Errorf("realitySettings = %#v", reality)
	}
	if reality["serverName"] != "www.example.com" {
		t.Errorf("realitySettings.serverName = %v, want www.example.com", reality["serverName"])
	}
	grpcSettings := stream["grpcSettings"].(map[string]any)
	if grpcSettings["serviceName"] != "grpcsvc" {
		t.Errorf("grpcSettings.serviceName = %v, want grpcsvc", grpcSettings["serviceName"])
	}
}

// TestGenerateXrayConfig_HTTP2Rejected is XR-01's regression test: h2/http
// used to be accepted and converted into an "http" streamSettings network
// (Xray's own former name for the transport) -- but real Xray-core v26.9.9
// removed that transport entirely and refuses to start with it, so
// generating that config was never actually usable. GenerateXrayConfig
// calls Profile.Validate first, which now rejects both up front instead of
// producing a config the real binary would only reject later.
func TestGenerateXrayConfig_HTTP2Rejected(t *testing.T) {
	for _, network := range []string{"h2", "http"} {
		t.Run(network, func(t *testing.T) {
			p := validProfile()
			p.Network = network
			p.Security = "tls"
			p.SNI = "cdn.example.com"
			p.Path = "/h2"
			p.Host = "cdn.example.com"

			if _, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p}); err == nil {
				t.Fatalf("GenerateXrayConfig with network=%q: want an error, real Xray-core removed this transport", network)
			}
		})
	}
}

func TestGenerateXrayConfig_ProductionAndPretestDoNotDrift(t *testing.T) {
	primary := validProfile()
	primary.Remark = "primary"

	prod, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, Outbound: primary})
	if err != nil {
		t.Fatalf("prod config: %v", err)
	}
	pretest, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 11080, Outbound: primary})
	if err != nil {
		t.Fatalf("pretest config: %v", err)
	}

	var prodDecoded, pretestDecoded map[string]any
	if err := json.Unmarshal(prod, &prodDecoded); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(pretest, &pretestDecoded); err != nil {
		t.Fatal(err)
	}

	prodOutbound := prodDecoded["outbounds"].([]any)[0]
	pretestOutbound := pretestDecoded["outbounds"].([]any)[0]
	prodJSON, _ := json.Marshal(prodOutbound)
	pretestJSON, _ := json.Marshal(pretestOutbound)
	if string(prodJSON) != string(pretestJSON) {
		t.Errorf("production and pretest outbounds diverged:\nprod:    %s\npretest: %s", prodJSON, pretestJSON)
	}

	prodInbounds := prodDecoded["inbounds"].([]any)
	pretestInbounds := pretestDecoded["inbounds"].([]any)
	if len(prodInbounds) != 2 || len(pretestInbounds) != 1 {
		t.Errorf("expected prod to have 2 inbounds and pretest 1, got %d and %d", len(prodInbounds), len(pretestInbounds))
	}
}

func TestGenerateXrayConfig_ListenHost(t *testing.T) {
	decode := func(opts XrayConfigOptions) []map[string]any {
		data, err := GenerateXrayConfig(opts)
		if err != nil {
			t.Fatalf("GenerateXrayConfig: %v", err)
		}
		var cfg struct {
			Inbounds []map[string]any `json:"inbounds"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return cfg.Inbounds
	}

	for _, in := range decode(XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, Outbound: validProfile()}) {
		if in["listen"] != "127.0.0.1" {
			t.Errorf("default listen = %v, want 127.0.0.1", in["listen"])
		}
	}
	for _, in := range decode(XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, ListenHost: "0.0.0.0", Outbound: validProfile()}) {
		if in["listen"] != "0.0.0.0" {
			t.Errorf("listen = %v, want 0.0.0.0", in["listen"])
		}
	}

	// Neither inbound asks for a password. With LANPort only the one that is
	// named leaves loopback -- the one Keenetic's Proxy interface connects to.
	for _, lan := range []int{1080, 1081} {
		for _, in := range decode(XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, ListenHost: "0.0.0.0", LANPort: lan, Outbound: validProfile()}) {
			want := "127.0.0.1"
			if int(in["port"].(float64)) == lan {
				want = "0.0.0.0"
			}
			if in["listen"] != want {
				t.Errorf("LANPort %d: the inbound on %v listens on %v, want %s", lan, in["port"], in["listen"], want)
			}
		}
	}
	// LANPort says which inbound ListenHost is for, not that there is one.
	for _, in := range decode(XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, LANPort: 1080, Outbound: validProfile()}) {
		if in["listen"] != "127.0.0.1" {
			t.Errorf("LANPort without ListenHost: listen = %v, want 127.0.0.1", in["listen"])
		}
	}
}

func TestGenerateXrayConfig_WGInbound(t *testing.T) {
	priv, pub, _ := GenerateWGKeypair()
	_, keeneticPub, _ := GenerateWGKeypair()
	psk, _ := GenerateWGPSK()

	base := XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, Outbound: validProfile()}

	// No WG option -> two inbounds, no wireguard.
	data, err := GenerateXrayConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := inboundProtocols(t, data); len(got) != 2 || contains(got, "wireguard") {
		t.Fatalf("without WG: protocols = %v", got)
	}

	// With WG option -> a third inbound.
	withWG := base
	withWG.WG = &WGInboundOptions{
		ListenHost: "0.0.0.0", Port: DefaultWGPort, SecretKey: priv, MTU: 1280,
		PeerPublicKey: keeneticPub, PeerPSK: psk,
	}
	data, err = GenerateXrayConfig(withWG)
	if err != nil {
		t.Fatalf("with WG: %v", err)
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 3 {
		t.Fatalf("want 3 inbounds, got %d", len(cfg.Inbounds))
	}
	wg := cfg.Inbounds[2]
	if wg["protocol"] != "wireguard" || wg["tag"] != "wg-in" || wg["listen"] != "0.0.0.0" {
		t.Fatalf("wg inbound shell = %#v", wg)
	}
	s := wg["settings"].(map[string]any)
	if s["secretKey"] != priv || s["kernelMode"] != false || s["mtu"].(float64) != 1280 {
		t.Errorf("wg settings = %#v", s)
	}
	peer := s["peers"].([]any)[0].(map[string]any)
	if peer["publicKey"] != keeneticPub || peer["preSharedKey"] != psk {
		t.Errorf("wg peer = %#v", peer)
	}
	if ips := peer["allowedIPs"].([]any); len(ips) != 1 || ips[0] != "0.0.0.0/0" {
		t.Errorf("allowedIPs = %#v", peer["allowedIPs"])
	}
	_ = pub

	// PSK omitted when empty; bad key rejected.
	withWG.WG.PeerPSK = ""
	if data, err = GenerateXrayConfig(withWG); err != nil {
		t.Fatal(err)
	} else {
		var c2 struct {
			Inbounds []map[string]any `json:"inbounds"`
		}
		_ = json.Unmarshal(data, &c2)
		p := c2.Inbounds[2]["settings"].(map[string]any)["peers"].([]any)[0].(map[string]any)
		if _, ok := p["preSharedKey"]; ok {
			t.Error("preSharedKey present despite empty PSK")
		}
	}
	withWG.WG.SecretKey = "truncated"
	if _, err := GenerateXrayConfig(withWG); err == nil {
		t.Error("expected error for a bad WG secret key")
	}
}

func TestGenerateXrayConfig_TunInbound(t *testing.T) {
	base := XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, Outbound: validProfile()}

	data, err := GenerateXrayConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := inboundProtocols(t, data); len(got) != 2 || contains(got, "tun") {
		t.Fatalf("without Tun: protocols = %v", got)
	}

	withTun := base
	withTun.Tun = &TunInboundOptions{Name: "opkgtun0", MTU: 1280}
	data, err = GenerateXrayConfig(withTun)
	if err != nil {
		t.Fatalf("with Tun: %v", err)
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 3 {
		t.Fatalf("want 3 inbounds, got %d", len(cfg.Inbounds))
	}
	tin := cfg.Inbounds[2]
	if tin["protocol"] != "tun" || tin["tag"] != "tun-in" {
		t.Fatalf("tun inbound shell = %#v", tin)
	}
	// The device is its only endpoint: no listen address, no port.
	for _, k := range []string{"listen", "port"} {
		if v, ok := tin[k]; ok {
			t.Errorf("tun inbound carries %q = %v, want it absent", k, v)
		}
	}
	s := tin["settings"].(map[string]any)
	if s["name"] != "opkgtun0" || s["mtu"].(float64) != 1280 {
		t.Errorf("tun settings = %#v", s)
	}
	// xray must not assign an address or install routes: ndm owns both.
	for _, k := range []string{"gateway", "autoSystemRoutingTable", "autoOutboundsInterface", "autoSystemDnsToGateway"} {
		if _, ok := s[k]; ok {
			t.Errorf("tun settings carry %q -- ndm owns the address and routes", k)
		}
	}

	// MTU omitted when zero; every other inbound keeps its listen/port.
	withTun.Tun.MTU = 0
	if data, err = GenerateXrayConfig(withTun); err != nil {
		t.Fatal(err)
	}
	var c2 struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	_ = json.Unmarshal(data, &c2)
	if _, ok := c2.Inbounds[2]["settings"].(map[string]any)["mtu"]; ok {
		t.Error("mtu present despite 0")
	}
	for _, in := range c2.Inbounds[:2] {
		if in["listen"] == nil || in["port"] == nil {
			t.Errorf("socks/http inbound lost its listen/port: %#v", in)
		}
	}

	for _, bad := range []TunInboundOptions{
		{Name: ""}, {Name: "has space"}, {Name: "a/b"}, {Name: "sixteen-chars-xx"}, {Name: "opkgtun0", MTU: -1}, {Name: "opkgtun0", MTU: 70000},
	} {
		withTun.Tun = &bad
		if _, err := GenerateXrayConfig(withTun); err == nil {
			t.Errorf("Tun %+v: expected an error", bad)
		}
	}
}

func TestTunSupportProbeConfig(t *testing.T) {
	data, err := TunSupportProbeConfig(TunInboundOptions{Name: "opkgtun0", MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, data)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0]["protocol"] != "tun" {
		t.Errorf("inbounds = %#v, want exactly the tun one", cfg.Inbounds)
	}
	// No profile involved: a freedom outbound only.
	if len(cfg.Outbounds) != 1 || cfg.Outbounds[0]["protocol"] != "freedom" {
		t.Errorf("outbounds = %#v, want a single freedom one", cfg.Outbounds)
	}
	if _, err := TunSupportProbeConfig(TunInboundOptions{Name: ""}); err == nil {
		t.Error("an unnamed device was accepted")
	}
}

func TestGenerateXrayConfig_TransparentInbound(t *testing.T) {
	// ListenHost left at its "" (-> 127.0.0.1) default at the top level,
	// deliberately: the transparent inbound must bind 0.0.0.0 on its own,
	// not because it inherited that from the top-level setting -- a
	// REDIRECT rule matching LAN-arriving traffic (internal/adaptiveroute)
	// rewrites the destination to the *receiving interface's own address*
	// (confirmed live -- see TransparentOptions' doc comment), never
	// loopback, so xray must be reachable there regardless of what
	// SOCKS/HTTP are bound to.
	base := XrayConfigOptions{SOCKSPort: 1080, HTTPPort: 1081, Outbound: validProfile()}

	data, err := GenerateXrayConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := inboundProtocols(t, data); len(got) != 2 || contains(got, "dokodemo-door") {
		t.Fatalf("without Transparent: protocols = %v", got)
	}

	withT := base
	withT.Transparent = &TransparentOptions{Port: 12345}
	data, err = GenerateXrayConfig(withT)
	if err != nil {
		t.Fatalf("with Transparent: %v", err)
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 3 {
		t.Fatalf("want 3 inbounds, got %d", len(cfg.Inbounds))
	}
	tin := cfg.Inbounds[2]
	if tin["protocol"] != "dokodemo-door" || tin["tag"] != "transparent-in" {
		t.Fatalf("transparent inbound shell = %#v", tin)
	}
	if tin["listen"] != "0.0.0.0" {
		t.Errorf("listen = %v, want 0.0.0.0 always -- REDIRECT for LAN-arriving traffic never targets loopback", tin["listen"])
	}
	if tin["port"].(float64) != 12345 {
		t.Errorf("port = %v, want 12345", tin["port"])
	}
	s := tin["settings"].(map[string]any)
	if s["network"] != "tcp,udp" || s["followRedirect"] != true {
		t.Errorf("transparent settings = %#v", s)
	}

	for _, bad := range []int{0, -1, 65536} {
		withT.Transparent = &TransparentOptions{Port: bad}
		if _, err := GenerateXrayConfig(withT); err == nil {
			t.Errorf("port %d: expected an error", bad)
		}
	}
}

func inboundProtocols(t *testing.T, data []byte) []string {
	t.Helper()
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, in := range cfg.Inbounds {
		out = append(out, in["protocol"].(string))
	}
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestGenerateXrayConfig_Errors(t *testing.T) {
	t.Run("no ports", func(t *testing.T) {
		_, err := GenerateXrayConfig(XrayConfigOptions{Outbound: validProfile()})
		if err == nil {
			t.Error("expected error when no inbound port is set")
		}
	})
	t.Run("invalid profile", func(t *testing.T) {
		p := validProfile()
		p.UUID = ""
		_, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
		if err == nil {
			t.Error("expected error for invalid outbound profile")
		}
	})
	t.Run("grpc with no serviceName or path", func(t *testing.T) {
		p := validProfile()
		p.Network = "grpc"
		p.ServiceName = ""
		p.Path = ""
		_, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
		if err == nil {
			t.Error("expected error for grpc network with no serviceName/path -- an empty grpcSettings.serviceName silently generates a non-functional tunnel")
		}
	})
	t.Run("naive profile without a running sidecar", func(t *testing.T) {
		// Profile.Validate() accepts a naive profile (it has no
		// UUID/Network/Security to check), so a missing SidecarSOCKS must
		// be rejected here with a clear reason -- not fall through to a
		// vless outbound built from empty fields, which would instead
		// fail deeper with a confusing "unsupported security \"\"".
		p := Profile{Protocol: "naive", Address: "n.example.com", Port: 443, User: "u", Password: "p"}
		_, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
		if err == nil {
			t.Fatal("expected an error -- no SidecarSOCKS was set")
		}
		if !strings.Contains(err.Error(), "naive") {
			t.Errorf("error = %q, want it to name naive as the reason", err.Error())
		}
	})
}

func TestGenerateXrayConfig_NaiveSidecarOutbound(t *testing.T) {
	p := Profile{Protocol: "naive", Remark: "Naive", Address: "n.example.com", Port: 8443, User: "alice", Password: "s3cret"}
	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p, SidecarSOCKS: 21090})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	outbound := decoded["outbounds"].([]any)[0].(map[string]any)
	if outbound["tag"] != "proxy" || outbound["protocol"] != "socks" {
		t.Fatalf("outbound = %#v, want tag=proxy protocol=socks", outbound)
	}
	// Must not leak the naive server's own address/credentials into the
	// xray config -- those live only in the sidecar's own argv.
	settings := outbound["settings"].(map[string]any)
	if want := (map[string]any{"address": "127.0.0.1", "port": float64(21090)}); !reflect.DeepEqual(settings, want) {
		t.Errorf("socks settings = %#v, want the flat form %#v", settings, want)
	}
	if strings.Contains(string(data), "n.example.com") || strings.Contains(string(data), "s3cret") {
		t.Errorf("naive server address/credentials leaked into the xray config: %s", data)
	}
}

func TestGenerateXrayConfig_AmneziaWGOutbound(t *testing.T) {
	p := Profile{
		Protocol: "amneziawg",
		Remark:   "AWG",
		Address:  "awg.example.com",
		Port:     443,
		AWG: &AmneziaWGParams{
			PrivateKey:          "AAAA=",
			Address:             AWGAddressList{"10.8.1.2/32"},
			DNS:                 []string{"8.8.8.8", "8.8.4.4"},
			PeerPublicKey:       "BBBB=",
			PresharedKey:        "CCCC=",
			AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
			PersistentKeepalive: 25,
			Jc:                  "4", Jmin: "40", Jmax: "70",
			H1:                  "1000000001-1000000010",
			HeaderProtectionKey: "DDDD=",
			RandomTrailers:      "on",
			DisableCookies:      "on",
		},
	}
	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	outbound := decoded["outbounds"].([]any)[0].(map[string]any)
	if outbound["tag"] != "proxy" || outbound["protocol"] != "wireguard" {
		t.Fatalf("outbound = %#v, want tag=proxy protocol=wireguard", outbound)
	}
	settings := outbound["settings"].(map[string]any)
	switch {
	case settings["IsClient"] != true:
		t.Errorf("IsClient = %v, want true", settings["IsClient"])
	case settings["secretKey"] != "AAAA=":
		t.Errorf("secretKey = %v", settings["secretKey"])
	case settings["jc"] != "4" || settings["jmin"] != "40" || settings["jmax"] != "70":
		t.Errorf("jc/jmin/jmax = %v/%v/%v", settings["jc"], settings["jmin"], settings["jmax"])
	case settings["h1"] != "1000000001-1000000010":
		t.Errorf("h1 = %v, want the range verbatim", settings["h1"])
	case settings["headerProtectionKey"] != "DDDD=":
		t.Errorf("headerProtectionKey = %v, want the base64 form verbatim (the patched core converts it)", settings["headerProtectionKey"])
	case settings["randomTrailers"] != "on" || settings["disableCookies"] != "on":
		t.Errorf("randomTrailers/disableCookies = %v/%v, want the profile's own on/on verbatim", settings["randomTrailers"], settings["disableCookies"])
	case settings["remoteDNS"] == nil:
		t.Error("remoteDNS missing")
	}
	if addr, ok := settings["address"].([]any); !ok || len(addr) != 1 || addr[0] != "10.8.1.2/32" {
		t.Errorf("address = %#v, want [10.8.1.2/32]", settings["address"])
	}
	peers, ok := settings["peers"].([]any)
	if !ok || len(peers) != 1 {
		t.Fatalf("peers = %#v, want exactly one", settings["peers"])
	}
	peer := peers[0].(map[string]any)
	switch {
	case peer["publicKey"] != "BBBB=":
		t.Errorf("peer publicKey = %v", peer["publicKey"])
	case peer["preSharedKey"] != "CCCC=":
		t.Errorf("peer preSharedKey = %v", peer["preSharedKey"])
	case peer["endpoint"] != "awg.example.com:443":
		t.Errorf("peer endpoint = %v, want awg.example.com:443 (from Profile.Address/Port)", peer["endpoint"])
	case peer["keepAlive"] != float64(25):
		t.Errorf("peer keepAlive = %v, want 25", peer["keepAlive"])
	}
	// No routing block, same invariant as every other protocol here --
	// see GenerateXrayConfig's own comment for why.
	if _, has := decoded["routing"]; has {
		t.Error("amneziawg outbound must not add a routing block")
	}
}

// TestGenerateXrayConfig_AmneziaWGDualStackAddress is AWG-02's regression
// test: a dual-stack client address must become two separate entries in
// xray's own settings.address array, not one string with a comma stuck
// inside it (which the previous []string{a.Address} wrapping produced
// whenever Address itself held a "v4, v6" pair).
func TestGenerateXrayConfig_AmneziaWGDualStackAddress(t *testing.T) {
	p := Profile{
		Protocol: "amneziawg",
		Address:  "awg.example.com",
		Port:     443,
		AWG: &AmneziaWGParams{
			PrivateKey:    "AAAA=",
			Address:       AWGAddressList{"10.8.1.2/32", "fd00::2/128"},
			PeerPublicKey: "BBBB=",
		},
	}
	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
	if err != nil {
		t.Fatalf("GenerateXrayConfig: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	settings := decoded["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	addr, ok := settings["address"].([]any)
	if !ok || len(addr) != 2 || addr[0] != "10.8.1.2/32" || addr[1] != "fd00::2/128" {
		t.Errorf("address = %#v, want [10.8.1.2/32 fd00::2/128] as two separate entries", settings["address"])
	}
}

// TestGenerateXrayConfig_AccessLogOffByDefault: xray logs every
// connection unless told otherwise, and on a router that is a flash
// write per connection -- plus Proxy0's health check every 5s -- in a
// 256 KB daemon.log that then loses the daemon's own messages within
// minutes (2026-09-27).
func TestGenerateXrayConfig_AccessLogOffByDefault(t *testing.T) {
	base := XrayConfigOptions{
		SOCKSPort: 10808,
		Outbound:  Profile{UUID: "u", Address: "example.com", Port: 443, Network: "tcp", Security: "none", Encryption: "none"},
	}
	logOf := func(o XrayConfigOptions) map[string]any {
		t.Helper()
		data, err := GenerateXrayConfig(o)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Log map[string]any `json:"log"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Log
	}

	if got := logOf(base); got["access"] != "none" || got["loglevel"] != "warning" {
		t.Errorf("default log = %v, want access none and loglevel warning", got)
	}
	base.AccessLog = true
	if got := logOf(base); got["access"] != nil {
		t.Errorf("with AccessLog: log = %v, want no access key (xray's default, stdout)", got)
	}
}
