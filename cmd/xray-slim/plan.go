package main

// The plan: what the "lite" flavor of Xray-core drops. It is written against
// the source layout of the tag named in planTag and is the ONLY thing that
// knows that layout. When a newer upstream tag moves something, applyPlan
// reports every needle that no longer matches (and the build or the
// generated-config check after it breaks loudly otherwise) -- adapting this
// table is the same chore as re-deriving the AmneziaWG patch for a new tag.
//
// The rule for what may go: our own config generator (internal/config/xray.go)
// never emits it, and our code only ever runs `xray version`, `xray run -c` and
// `xray run -test -c`. What stays: inbounds socks/http/dokodemo-door/wireguard/
// tun; outbounds vless (tcp, ws, grpc, xhttp over none/tls/reality), wireguard
// (AmneziaWG), socks, freedom, blackhole.

const planTag = "v26.11.9"

const xrayModule = "github.com/xtls/xray-core/"

// fileWrite replaces (or creates) a file with fixed content.
type fileWrite struct {
	File    string
	Content string
}

// filePrune applies pruneOps to one file.
type filePrune struct {
	File string
	Ops  pruneOps
}

// step is one themed cut. Within a step, files are pruned first, then
// removed, then written.
type step struct {
	Name   string
	Why    string
	Prune  []filePrune
	Remove []string
	Write  []fileWrite
}

func imp(paths ...string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = xrayModule + p
	}
	return out
}

// tunSystemDNSStub replaces proxy/tun/tun_system_dns.go. The real file serves
// only the optional autoSystemDnsToGateway takeover (it asks app/dns and
// proxy/dns whether a query would be answered), which our configs never set;
// the stub keeps the one symbol tun_linux.go calls and drops the dependency on
// the DNS app -- and with it the DNS client/server, QUIC DNS and their tables.
const tunSystemDNSStub = `//go:build (linux && !android) || freebsd

package tun

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
)

// Lite build: the optional system-DNS takeover (autoSystemDnsToGateway) is not
// compiled in, so the TUN inbound no longer needs app/dns or proxy/dns.
var verifyDNSRouting = func(ctx context.Context, inboundTag, source, address string) error {
	return errors.New("system DNS takeover is not available in the lite build")
}
`

// appFields expands "X" into the Config field plus the two if-statements that
// copy/build it (Override and Build in infra/conf/xray.go).
func appFields(names ...string) pruneOps {
	var o pruneOps
	for _, n := range names {
		o.Field = append(o.Field, n)
		o.If = append(o.If, "o."+n+" != nil", "c."+n+" != nil")
	}
	return o
}

var plan = []step{
	{
		Name: "protocols",
		Why:  "VMess, Trojan, Shadowsocks, Hysteria, Masque, the DNS outbound and Loopback are never generated (tiny on their own: the savings come from the steps below)",
		Prune: []filePrune{
			{File: "main/distro/all/all.go", Ops: pruneOps{Import: imp(
				"proxy/dns", "proxy/loopback", "proxy/masque", "proxy/shadowsocks", "proxy/trojan",
				"proxy/vmess/inbound", "proxy/vmess/outbound")}},
			{File: "infra/conf/xray.go", Ops: pruneOps{
				Key: []string{`"shadowsocks"`, `"vmess"`, `"trojan"`, `"hysteria"`, `"masque"`, `"loopback"`, `"dns"`},
				// validateOutboundTransportSecurity's trojan branch
				Stmt: []string{"rawConfig.(*TrojanClientConfig)"},
			}},
		},
		Remove: []string{
			"infra/conf/shadowsocks.go", "infra/conf/vmess.go", "infra/conf/trojan.go",
			"infra/conf/hysteria.go", "infra/conf/masque.go", "infra/conf/dns_proxy.go",
			"infra/conf/loopback.go",
		},
	},
	{
		Name: "cli",
		Why:  "the router runs `xray version`, `run` and `run -test` only: no x25519/uuid/api/convert commands, no TOML or YAML configs (the api command alone pulled VMess, Trojan and Shadowsocks back in)",
		Prune: []filePrune{
			{File: "main/distro/all/all.go", Ops: pruneOps{Import: imp("main/commands/all", "main/toml", "main/yaml")}},
			{File: "infra/conf/serial/loader.go", Ops: pruneOps{
				Decl: []string{"DecodeTOMLConfig", "LoadTOMLConfig", "DecodeYAMLConfig", "LoadYAMLConfig"}}},
			{File: "infra/conf/serial/builder.go", Ops: pruneOps{
				Stmt: []string{`ReaderDecoderByFormat["yaml"]`, `ReaderDecoderByFormat["toml"]`}}},
		},
	},
	{
		Name: "finalmask",
		Why:  "finalmask (fragment, noise, sudoku, xdns, udphop, salamander, realm with its STUN/UPnP/NAT libraries) is imported only by the config builder and never generated",
		Prune: []filePrune{
			{File: "infra/conf/transport_internet.go", Ops: pruneOps{
				Field: []string{"FinalMask"},
				If:    []string{"c.FinalMask != nil"}}},
		},
		Remove: []string{"infra/conf/transport_finalmask.go"},
	},
	{
		Name: "transports",
		Why:  "mKCP, HTTPUpgrade, XDrive, Hysteria and Masque transports are never generated; tcp, ws, grpc, xhttp, tls and reality stay",
		Prune: []filePrune{
			{File: "main/distro/all/all.go", Ops: pruneOps{Import: imp(
				"transport/internet/kcp", "transport/internet/httpupgrade",
				"transport/internet/xdrive", "transport/internet/masque")}},
			{File: "infra/conf/transport_internet.go", Ops: pruneOps{
				Case:  []string{`"kcp"`, `"httpupgrade"`, `"hysteria"`, `"masque"`, `"xdrive"`},
				Field: []string{"KCPSettings", "HTTPUPGRADESettings", "HysteriaSettings", "MASQUESettings", "XDRIVESettings"},
				If: []string{
					"c.KCPSettings != nil", "c.HTTPUPGRADESettings != nil", "c.HysteriaSettings != nil",
					"c.MASQUESettings != nil", "c.XDRIVESettings != nil", `config.ProtocolName == "xdrive"`},
				Stmt: []string{"xdriveH3 = config.ProtocolName", "var xdriveH3 bool"},
			}},
			{File: "infra/conf/transport_method.go", Ops: pruneOps{Decl: []string{
				"KCPConfig", "KCPConfig.*", "HttpUpgradeConfig", "HttpUpgradeConfig.*",
				"Bandwidth", "Bandwidth.*", "Masquerade", "HysteriaConfig", "HysteriaConfig.*",
				"MasqueWarpConfig", "MasqueConfig", "MasqueConfig.*",
				"parseWarpAddress", "decodeWarpKey", "parseWarpPublicKey", "parseWarpPrivateKey",
				"XDriveConfig", "XDriveConfig.*", "XDriveS3Config"}}},
			{File: "infra/conf/xray.go", Ops: pruneOps{
				Decl: []string{"validateXDrive"},
				Stmt: []string{"validateXDrive(", "ts.(*masque.ServerConfig)", "ts.(*masque.ClientConfig)"}}},
			// the inbound worker special-cases the Hysteria server
			{File: "app/proxyman/inbound/worker.go", Ops: pruneOps{Stmt: []string{"hysteria_proxy.Server"}}},
		},
	},
	{
		Name: "apps",
		Why:  "xray's own gRPC API, stats, metrics, routing, observatory, geodata and FakeDNS: our config has only log + inbounds + outbounds and the first outbound is the default",
		Prune: []filePrune{
			{File: "main/distro/all/all.go", Ops: pruneOps{Import: imp(
				"app/commander", "app/log/command", "app/proxyman/command", "app/stats/command",
				"app/observatory/command", "app/observatory", "app/dns/fakedns", "app/geodata",
				"app/metrics", "app/router", "app/stats")}},
			{File: "infra/conf/xray.go", Ops: func() pruneOps {
				o := appFields("RouterConfig", "API", "Metrics", "Stats", "FakeDNS", "Observatory",
					"BurstObservatory", "Version", "Geodata")
				o.Decl = []string{"StatsConfig", "StatsConfig.*"}
				return o
			}()},
		},
		Remove: []string{
			"infra/conf/api.go", "infra/conf/metrics.go", "infra/conf/router.go",
			"infra/conf/router_strategy.go", "infra/conf/observatory.go", "infra/conf/version.go",
			"infra/conf/geodata.go", "infra/conf/fakedns.go",
			"infra/conf/init.go", // only registers the FakeDNS post-processing stage
		},
	},
	{
		Name: "dns",
		Why:  "xray's own DNS client/server (app/dns) is only pulled in by the TUN inbound's optional system-DNS takeover, which the stub below drops",
		Prune: []filePrune{
			{File: "main/distro/all/all.go", Ops: pruneOps{Import: imp("app/dns")}},
			{File: "infra/conf/xray.go", Ops: appFields("DNSConfig")},
		},
		Remove: []string{"infra/conf/dns.go"},
		Write:  []fileWrite{{File: "proxy/tun/tun_system_dns.go", Content: tunSystemDNSStub}},
	},
}
