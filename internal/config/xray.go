package config

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
)

// XrayConfigOptions parameterizes GenerateXrayConfig. The same generator
// produces both the production config and the isolated recovery-pretest
// config (internal/failover, M4) — only the ports and which Profile is
// used as the outbound differ, so the two configs cannot structurally
// drift apart from each other.
type XrayConfigOptions struct {
	SOCKSPort  int     // local SOCKS5 inbound port; 0 disables it
	HTTPPort   int     // local HTTP inbound port; 0 disables it
	ListenHost string  // inbound bind address; "" -> "127.0.0.1". Set to "0.0.0.0" so Keenetic's Proxy0 can reach the inbound over the LAN.
	LANPort    int     // the one of SOCKSPort and HTTPPort that ListenHost is for, the other staying on loopback; 0 -> both (see listenFor)
	Outbound   Profile // the profile to route all traffic through
	XHTTPMode  string  // "" -> keep the profile's own mode; otherwise force this xhttp mode (Config.XHTTPMode)

	// AccessLog keeps xray's access log -- one line per connection -- on.
	// Off (the zero value) writes `"access": "none"`. xray logs every
	// connection by default, and the supervisor sends that into
	// daemon.log on the router's flash: one write per connection, plus
	// Proxy0's own health check every 5 seconds since 2026-09-27. In a
	// 256 KB log that pushed the daemon's own messages -- startup, errors
	// -- out within minutes, and kept the file being rewritten by the
	// trim. Warnings and errors from xray itself still reach daemon.log
	// either way (loglevel warning). Config.XrayAccessLog turns it back
	// on for debugging.
	AccessLog bool

	// SmallRAM is for a router with 128 MB of RAM (meminfo.Small): keep little in
	// the buffers of XHTTP, see smallH2Params.
	SmallRAM bool

	// SidecarSOCKS is the local port a `naive` sidecar process is
	// listening on (internal/failover starts and owns that process; this
	// package never launches anything). Required when Outbound.Protocol
	// == "naive" -- ignored otherwise.
	SidecarSOCKS int

	// WG, when set, adds a `wireguard` inbound so Keenetic can carry
	// selected LAN traffic into xray over an in-router WireGuard hop
	// instead of (or alongside) Proxy0/SOCKS. Never set for the isolated
	// recovery-pretest instance.
	WG *WGInboundOptions

	// Tun, when set, adds a `tun` inbound that attaches to a kernel device
	// ndm already created (a Keenetic OpkgTun interface), so selected LAN
	// traffic reaches xray as raw IP packets with no SOCKS hop and no
	// extra process. Never set for the isolated recovery-pretest instance.
	Tun *TunInboundOptions

	// Transparent, when set, adds a `dokodemo-door` inbound for
	// REDIRECT-based transparent proxying -- adaptive per-IP routing
	// (Susanin Phase 2, see docs/HANDOFF-susanin.md) points an iptables
	// REDIRECT rule at this port for destinations its own classifier has
	// confirmed are blocked, so that traffic rides whatever vless/naive
	// profile is currently the live outbound below, same as every other
	// inbound here -- no separate egress, no second daemon. Never set
	// for the isolated recovery-pretest instance.
	Transparent *TransparentOptions
}

// TransparentOptions describes the xray `dokodemo-door` inbound used for
// REDIRECT-based transparent proxying. Always binds 0.0.0.0 -- confirmed
// live (2026-09-14) that this must NOT be 127.0.0.1: iptables' REDIRECT
// target rewrites the destination to the *primary address of the
// incoming interface* for a non-locally-generated packet, only mapping
// to 127.0.0.1 for packets the router itself originates (see
// iptables-extensions(8)'s own REDIRECT description). Our REDIRECT rule
// matches on `-i <lan-iface>` (internal/adaptiveroute), so every packet
// it catches arrives on the LAN bridge and gets rewritten to *that
// interface's own address* (e.g. the router's 192.168.1.1), never
// loopback. Binding only 127.0.0.1 silently black-holed every redirected
// connection -- the classifier still worked (ipset populated correctly),
// but nothing ever reached xray. Same accepted exposure as Proxy0/WG's
// own "must be reachable from the LAN" 0.0.0.0 bind: relies on
// Keenetic's own firewall keeping the WAN out, not on this port being
// otherwise unreachable.
type TransparentOptions struct {
	Port int // TCP+UDP listen port
}

// WGInboundOptions describes the xray `wireguard` inbound for the
// in-router WG transport. xray is the WG "server"; the single peer is
// the Keenetic WireGuard interface.
type WGInboundOptions struct {
	ListenHost     string   // bind address (0.0.0.0 so Keenetic reaches it over the LAN)
	Port           int      // UDP listen port
	SecretKey      string   // xray's WG private key, base64
	MTU            int      // 0 -> omit (xray default)
	PeerPublicKey  string   // the Keenetic interface's public key, base64
	PeerPSK        string   // shared pre-shared key, base64; "" -> omit
	PeerAllowedIPs []string // nil -> ["0.0.0.0/0"]
}

// TunInboundOptions describes the xray `tun` inbound for the in-router
// OpkgTun transport. xray only attaches to the device by name: it assigns
// no address and installs no routes (no gateway / autoSystemRoutingTable),
// because Keenetic owns both -- the address on the interface, the routes
// through the routing table, withdrawn by ndm itself while xray is down.
type TunInboundOptions struct {
	Name string // kernel device name, as ndm made it ("opkgtun0")
	MTU  int    // 0 -> omit (xray default)
}

// listenFor is where the socks or http inbound on port listens. Neither asks
// for a password, so whatever can connect to one has the tunnel -- and
// Keenetic's Proxy interface connects to one of them only. That one goes on
// ListenHost; the other stays where the router alone reaches it. Both of them
// on all interfaces is what it used to be, and what LANPort 0 still gives.
func (o XrayConfigOptions) listenFor(port int) string {
	if o.ListenHost != "" && (o.LANPort == 0 || o.LANPort == port) {
		return o.ListenHost
	}
	return "127.0.0.1"
}

// GenerateXrayConfig renders an Xray-core JSON config. There is
// deliberately no `routing` block with geosite/geoip rules — this project
// ships no geodata, so the single "proxy" outbound (the first entry,
// Xray's default when nothing else matches) carries all traffic that
// reaches xray. Deciding *which* traffic reaches it is Keenetic's job:
// point the whole LAN at Proxy0, or route selected domains/subnets there
// with `keenetic-xray routes` (internal/keenetic drives Keenetic's own
// DNS-based routing) — either way xray itself stays a dumb single tunnel.
func GenerateXrayConfig(opts XrayConfigOptions) ([]byte, error) {
	if opts.SOCKSPort == 0 && opts.HTTPPort == 0 {
		return nil, fmt.Errorf("at least one of SOCKSPort or HTTPPort must be set")
	}
	if err := opts.Outbound.Validate(); err != nil {
		return nil, fmt.Errorf("invalid outbound profile: %w", err)
	}

	var inbounds []xrayInbound
	if opts.SOCKSPort != 0 {
		inbounds = append(inbounds, xrayInbound{
			Listen:   opts.listenFor(opts.SOCKSPort),
			Port:     opts.SOCKSPort,
			Protocol: "socks",
			Settings: map[string]any{"udp": true},
			Tag:      "socks-in",
		})
	}
	if opts.HTTPPort != 0 {
		inbounds = append(inbounds, xrayInbound{
			Listen:   opts.listenFor(opts.HTTPPort),
			Port:     opts.HTTPPort,
			Protocol: "http",
			Settings: map[string]any{},
			Tag:      "http-in",
		})
	}
	if opts.WG != nil {
		wgIn, err := wgInbound(*opts.WG)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, wgIn)
	}
	if opts.Tun != nil {
		tunIn, err := tunInbound(*opts.Tun)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, tunIn)
	}
	if opts.Transparent != nil {
		tIn, err := transparentInbound(*opts.Transparent)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, tIn)
	}

	outbound, err := buildOutbound(opts.Outbound, opts.XHTTPMode, opts.SidecarSOCKS, opts.SmallRAM)
	if err != nil {
		return nil, err
	}

	access := "none"
	if opts.AccessLog {
		access = "" // omitted: xray's default, stdout -- which the supervisor sends to daemon.log
	}
	cfg := xrayConfig{
		Log:      xrayLog{LogLevel: "warning", Access: access},
		Inbounds: inbounds,
		Outbounds: []xrayOutbound{
			outbound,
			{Tag: "direct", Protocol: "freedom"},
		},
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding xray config: %w", err)
	}
	return data, nil
}

// wgInbound renders the `wireguard` inbound. kernelMode is false --
// Entware has no kernel WireGuard module, xray does it in userspace.
func wgInbound(o WGInboundOptions) (xrayInbound, error) {
	switch {
	case o.ListenHost == "":
		return xrayInbound{}, fmt.Errorf("wireguard inbound: ListenHost required")
	case o.Port <= 0 || o.Port > 65535:
		return xrayInbound{}, fmt.Errorf("wireguard inbound: bad port %d", o.Port)
	case !ValidWGKey(o.SecretKey):
		return xrayInbound{}, fmt.Errorf("wireguard inbound: SecretKey is not a valid key")
	case !ValidWGKey(o.PeerPublicKey):
		return xrayInbound{}, fmt.Errorf("wireguard inbound: PeerPublicKey is not a valid key")
	case o.PeerPSK != "" && !ValidWGKey(o.PeerPSK):
		return xrayInbound{}, fmt.Errorf("wireguard inbound: PeerPSK is not a valid key")
	}

	allowed := o.PeerAllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0"}
	}
	peer := map[string]any{
		"publicKey":  o.PeerPublicKey,
		"allowedIPs": allowed,
	}
	if o.PeerPSK != "" {
		peer["preSharedKey"] = o.PeerPSK
	}
	settings := map[string]any{
		"secretKey":  o.SecretKey,
		"kernelMode": false,
		"peers":      []map[string]any{peer},
	}
	if o.MTU > 0 {
		settings["mtu"] = o.MTU
	}
	return xrayInbound{
		Listen:   o.ListenHost,
		Port:     o.Port,
		Protocol: "wireguard",
		Settings: settings,
		Tag:      "wg-in",
	}, nil
}

// TunSupportProbeConfig renders the smallest config that makes xray build a
// `tun` inbound: that inbound and a freedom outbound. `xray run -test` on it
// says whether the installed core knows the protocol, without involving any
// profile -- an AmneziaWG or naive primary needs things that check is not
// about, and would fail it for reasons of its own.
func TunSupportProbeConfig(o TunInboundOptions) ([]byte, error) {
	in, err := tunInbound(o)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(xrayConfig{
		Log:       xrayLog{LogLevel: "none"},
		Inbounds:  []xrayInbound{in},
		Outbounds: []xrayOutbound{{Tag: "direct", Protocol: "freedom"}},
	}, "", "  ")
}

// tunInbound renders the `tun` inbound. It has no listen address or port --
// the device is its only endpoint -- hence the omitempty on those two
// fields of xrayInbound. Like wg-in and transparent-in it needs no routing
// block: it falls through to the single default "proxy" outbound.
func tunInbound(o TunInboundOptions) (xrayInbound, error) {
	if !validNetdevName(o.Name) {
		return xrayInbound{}, fmt.Errorf("tun inbound: bad device name %q", o.Name)
	}
	if o.MTU < 0 || o.MTU > 65535 {
		return xrayInbound{}, fmt.Errorf("tun inbound: bad MTU %d", o.MTU)
	}
	settings := map[string]any{"name": o.Name}
	if o.MTU > 0 {
		settings["mtu"] = o.MTU
	}
	return xrayInbound{
		Protocol: "tun",
		Settings: settings,
		Tag:      "tun-in",
	}, nil
}

// validNetdevName reports whether s can be a Linux network device name:
// 1..15 bytes (IFNAMSIZ - 1), no '/', no whitespace.
func validNetdevName(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, r := range s {
		if r == '/' || r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// transparentInbound renders the `dokodemo-door` inbound. followRedirect
// makes xray recover the real destination via SO_ORIGINAL_DST (TCP) / the
// packet's own original destination (UDP) instead of treating 127.0.0.1
// itself as the target -- confirmed against infra/conf/dokodemo.go at
// this project's pinned xray-core tag. No routing block is needed for
// this inbound any more than for socks-in/http-in/wg-in above: it falls
// through to the same single default "proxy" outbound.
func transparentInbound(o TransparentOptions) (xrayInbound, error) {
	if o.Port <= 0 || o.Port > 65535 {
		return xrayInbound{}, fmt.Errorf("dokodemo-door inbound: bad port %d", o.Port)
	}
	return xrayInbound{
		Listen:   "0.0.0.0",
		Port:     o.Port,
		Protocol: "dokodemo-door",
		Settings: map[string]any{
			"network":        "tcp,udp",
			"followRedirect": true,
		},
		Tag: "transparent-in",
	}, nil
}

func buildOutbound(p Profile, xhttpMode string, sidecarSOCKS int, smallRAM bool) (xrayOutbound, error) {
	// Protocol == "naive" doesn't speak vless at all -- its egress is a
	// separate `naive` process (internal/naivecore + the process manager
	// in internal/failover) that does the actual censorship-resistant
	// HTTP/2 CONNECT hop. xray's own outbound is just a plain socks
	// client pointed at that local sidecar; everything below this branch
	// (UUID/streamSettings) is vless-only and does not apply.
	if p.Protocol == "naive" {
		if sidecarSOCKS == 0 {
			return xrayOutbound{}, fmt.Errorf("profile %q: naive egress requires a running sidecar (SidecarSOCKS not set)", p.Remark)
		}
		return xrayOutbound{
			Tag:      "proxy",
			Protocol: "socks",
			Settings: map[string]any{"address": "127.0.0.1", "port": sidecarSOCKS},
		}, nil
	}

	// Protocol == "amneziawg" -- also doesn't speak vless: a direct
	// `wireguard` outbound on the vendored, AmneziaWG-patched xray-core
	// (see packaging/xray-core/amneziawg-<tag>.patch,
	// docs/HANDOFF-amneziawg.md). No sidecar, no second process -- unlike
	// naive above, the patched binary this project already ships
	// understands AWG's obfuscation fields directly.
	if p.Protocol == "amneziawg" {
		return buildAmneziaWGOutbound(p)
	}

	// The flat form: xray reads it since v25.10.15 and, from v26.12.22 on,
	// refuses the nested "vnext" (and "servers", for the socks outbound above)
	// that used to be the only one.
	settings := map[string]any{
		"address":    p.Address,
		"port":       p.Port,
		"id":         p.UUID,
		"encryption": firstNonEmpty(p.Encryption, "none"),
	}
	if p.Flow != "" {
		settings["flow"] = p.Flow
	}

	stream, err := buildStreamSettings(p, xhttpMode, smallRAM)
	if err != nil {
		return xrayOutbound{}, err
	}

	return xrayOutbound{
		Tag:            "proxy",
		Protocol:       "vless",
		Settings:       settings,
		StreamSettings: stream,
	}, nil
}

// buildAmneziaWGOutbound builds a direct `wireguard` outbound for an
// AmneziaWG profile. Field spellings here must match
// infra/conf/wireguard.go's own json tags in the vendored patch exactly
// (confirmed camelCase, e.g. "headerProtectionKey", "remoteDNS") -- this
// project defined that spelling itself when writing the patch (see
// docs/HANDOFF-amneziawg.md), so buildOutbound and the patch have to
// agree, not follow some external spec. Every AWG obfuscation field is
// relayed exactly as ParseAmneziaWGURI stored it -- see
// AmneziaWGParams' own doc comment for why nothing here parses or
// reinterprets any of them.
func buildAmneziaWGOutbound(p Profile) (xrayOutbound, error) {
	a := p.AWG
	if a == nil {
		return xrayOutbound{}, fmt.Errorf("profile %q: amneziawg egress requires AWG parameters", p.Remark)
	}

	peer := map[string]any{
		"publicKey": a.PeerPublicKey,
		"endpoint":  net.JoinHostPort(p.Address, strconv.Itoa(p.Port)),
	}
	if a.PresharedKey != "" {
		peer["preSharedKey"] = a.PresharedKey
	}
	if len(a.AllowedIPs) > 0 {
		peer["allowedIPs"] = a.AllowedIPs
	}
	if a.PersistentKeepalive > 0 {
		peer["keepAlive"] = a.PersistentKeepalive
	}

	settings := map[string]any{
		"IsClient":  true,
		"secretKey": a.PrivateKey,
		"peers":     []map[string]any{peer},
	}
	if len(a.Address) > 0 {
		settings["address"] = []string(a.Address)
	}
	if len(a.DNS) > 0 {
		settings["remoteDNS"] = a.DNS
	}
	if a.MTU > 0 {
		settings["mtu"] = a.MTU
	}
	for jsonKey, v := range map[string]string{
		"jc": a.Jc, "jmin": a.Jmin, "jmax": a.Jmax,
		"s1": a.S1, "s2": a.S2, "s3": a.S3, "s4": a.S4,
		"h1": a.H1, "h2": a.H2, "h3": a.H3, "h4": a.H4,
		"i1": a.I1, "i2": a.I2, "i3": a.I3, "i4": a.I4, "i5": a.I5,
		"headerProtectionKey":    a.HeaderProtectionKey,
		"contentPaddingAddition": a.ContentPaddingAddition,
		"rekeyAfterTime":         a.RekeyAfterTime,
		"rekeyTimeout":           a.RekeyTimeout,
		"rejectAfterTime":        a.RejectAfterTime,
		"keepaliveTimeout":       a.KeepaliveTimeout,
		"maxHandshakeAttempts":   a.MaxHandshakeAttempts,
		"randomTrailers":         a.RandomTrailers,
		"disableCookies":         a.DisableCookies,
	} {
		if v != "" {
			settings[jsonKey] = v
		}
	}

	return xrayOutbound{
		Tag:      "proxy",
		Protocol: "wireguard",
		Settings: settings,
	}, nil
}

// smallH2Params is how much of a download XHTTP may hold for a client that has
// not taken it yet, on a router with 128 MB of RAM. By itself xray does as
// Chromium does, 15 MB per connection and 6 per stream, and where the processor is
// the bottleneck that fills up: on an emulated router 24 downloads at once made the
// core grow to 76 MB, and it was killed for it. With these, and the limit that
// coreEnv sets, 60 at once left 17 MB free. One download still gets 80 Mbit/s at
// 50 ms, more than such a processor decrypts. A core that does not know the key
// ignores it.
func smallH2Params() map[string]any {
	return map[string]any{
		"MaxReceiveBufferPerConnection": 4 << 20,
		"MaxReceiveBufferPerStream":     512 << 10,
	}
}

// boundH2Buffers puts smallH2Params into XHTTP settings that have no h2Params of
// their own, and into those of a separate connection for the download, if there is
// one: xray does not hand them down to it.
func boundH2Buffers(settings map[string]any) {
	if extra, ok := settings["extra"].(map[string]any); ok { // all but host, path and mode is taken from there
		settings = extra
	}
	if _, own := settings["h2Params"]; !own {
		settings["h2Params"] = smallH2Params()
	}
	download, _ := settings["downloadSettings"].(map[string]any)
	for _, name := range []string{"xhttpSettings", "splithttpSettings"} { // the second is its old name
		if nested, ok := download[name].(map[string]any); ok {
			boundH2Buffers(nested)
		}
	}
}

func buildStreamSettings(p Profile, xhttpMode string, smallRAM bool) (map[string]any, error) {
	stream := map[string]any{
		"network": p.Network,
	}

	switch p.Security {
	case "none":
		stream["security"] = "none"
	case "tls":
		tlsSettings := map[string]any{}
		if p.SNI != "" {
			tlsSettings["serverName"] = p.SNI
		}
		if p.Fingerprint != "" {
			tlsSettings["fingerprint"] = p.Fingerprint
		}
		if len(p.ALPN) > 0 {
			tlsSettings["alpn"] = p.ALPN
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = tlsSettings
	case "reality":
		realitySettings := map[string]any{
			"publicKey": p.PublicKey,
			"shortId":   p.ShortID,
		}
		if p.SNI != "" {
			realitySettings["serverName"] = p.SNI
		}
		if p.Fingerprint != "" {
			realitySettings["fingerprint"] = p.Fingerprint
		}
		if p.SpiderX != "" {
			realitySettings["spiderX"] = p.SpiderX
		}
		stream["security"] = "reality"
		stream["realitySettings"] = realitySettings
	default:
		return nil, fmt.Errorf("unsupported security %q", p.Security)
	}

	switch p.Network {
	case "tcp":
		if p.HeaderType != "" && p.HeaderType != "none" {
			stream["tcpSettings"] = map[string]any{
				"header": map[string]any{"type": p.HeaderType},
			}
		}
	case "ws":
		wsSettings := map[string]any{}
		if p.Path != "" {
			wsSettings["path"] = p.Path
		}
		if p.Host != "" {
			// The independent "host" key, not headers.Host: xray-core
			// (v26.3.27 through v26.10.21 alike) moves headers.Host into
			// it anyway, but prints "This feature "host" in "headers" is
			// deprecated, will be removed soon" doing so -- and once
			// removed the Host header of a CDN-fronted ws profile would
			// silently be lost. Same resulting websocket.Config either way.
			wsSettings["host"] = p.Host
		}
		stream["wsSettings"] = wsSettings
	case "grpc":
		svc := firstNonEmpty(p.ServiceName, p.Path)
		if svc == "" {
			return nil, fmt.Errorf("grpc network requires a serviceName or path")
		}
		stream["grpcSettings"] = map[string]any{"serviceName": svc}
	case "xhttp":
		// Seed from the share link's `extra` blob (xmux + sc* + padding
		// tuning) so those keys reach xray verbatim; then the dedicated
		// path/host/mode fields win over anything `extra` also carried.
		xhttpSettings := map[string]any{}
		if len(p.XHTTPExtra) > 0 {
			var extra map[string]any
			if err := json.Unmarshal(p.XHTTPExtra, &extra); err != nil {
				return nil, fmt.Errorf("xhttp_extra: %w", err)
			}
			for k, v := range extra {
				xhttpSettings[k] = v
			}
		}
		if p.Path != "" {
			xhttpSettings["path"] = p.Path
		}
		if p.Host != "" {
			xhttpSettings["host"] = p.Host
		}
		mode := p.Mode
		if xhttpMode != "" {
			mode = xhttpMode // Config.XHTTPMode global override
		}
		if mode != "" {
			xhttpSettings["mode"] = mode
		}
		if smallRAM {
			boundH2Buffers(xhttpSettings)
		}
		stream["xhttpSettings"] = xhttpSettings
	default:
		return nil, fmt.Errorf("unsupported network %q", p.Network)
	}

	return stream, nil
}

type xrayConfig struct {
	Log       xrayLog        `json:"log"`
	Inbounds  []xrayInbound  `json:"inbounds"`
	Outbounds []xrayOutbound `json:"outbounds"`
}

type xrayLog struct {
	LogLevel string `json:"loglevel"`
	Access   string `json:"access,omitempty"` // "none" disables the access log; omitted -> stdout
}

type xrayInbound struct {
	Listen   string         `json:"listen,omitempty"` // every inbound but `tun` always sets it
	Port     int            `json:"port,omitempty"`   // ditto, and is validated > 0 first
	Protocol string         `json:"protocol"`
	Settings map[string]any `json:"settings"`
	Tag      string         `json:"tag"`
}

type xrayOutbound struct {
	Tag            string         `json:"tag"`
	Protocol       string         `json:"protocol"`
	Settings       map[string]any `json:"settings,omitempty"`
	StreamSettings map[string]any `json:"streamSettings,omitempty"`
}
