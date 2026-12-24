package main

// The lite flavor. The rule for what may go: our own config generator
// (internal/config/xray.go) never emits it, and our code only ever runs
// `xray version`, `xray run -c` and `xray run -test -c`. What stays: inbounds
// socks/http/dokodemo-door/wireguard/tun; outbounds vless (tcp, ws, grpc, xhttp
// over none/tls/reality), wireguard (AmneziaWG), socks, freedom, blackhole.
//
// What a binary weighs is mostly libraries, and one cut counts for more than
// its own size: the last user of text/template. That package calls methods by a
// name it computes, so with it linked the linker has to keep EVERY exported
// method of every type in the program; without it the unused ones go (about a
// fifth of the lite core). build-lite.sh fails the build if it comes back --
// google.golang.org/grpc brings it too, hence its `grpcnotrace` build tag there.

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

// The optional system-DNS takeover (autoSystemDnsToGateway) is not compiled
// into this cut-down build, so the TUN inbound needs neither app/dns nor proxy/dns.
var verifyDNSRouting = func(ctx context.Context, inboundTag, source, address string) error {
	return errors.New("system DNS takeover is not available in this build")
}
`

// routerStub replaces the whole of app/router: the core runtime and the
// dispatcher hold a *router.Router even when a config has no "routing", and
// the real type brings the rule matchers, balancers, webhooks and the Lua
// engine along. A router without rules answers ErrNoClue, which is what makes
// the dispatcher take the default outbound -- ours, always.
const routerStub = `package router

import (
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
)

// Router of a cut-down build: it has no rules, so nothing ever matches.
type Router struct{}

func (*Router) PickRoute(routing.Context) (routing.Route, error) { return nil, common.ErrNoClue }

func (*Router) Start() error { return nil }

func (*Router) Close() error { return nil }
`

// rawListenStub wraps the raw (tcp) listener the local inbounds use. The TLS
// and REALITY halves are cut out of it, and an inbound that asks for one must
// not quietly listen in the clear.
const rawListenStub = `package raw

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// ListenTCP of a cut-down build, which is a client only.
func ListenTCP(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	if streamSettings.SecuritySettings != nil {
		return nil, errors.New("this build is a client only: no TLS or REALITY on inbounds")
	}
	return listenPlainTCP(ctx, address, port, streamSettings, handler)
}
`

// realityConnStub keeps the server-side type that proxy/ and the VLESS inbound
// switch on; the REALITY server library itself goes.
const realityConnStub = `package reality

import gotls "crypto/tls"

// Conn is the server side of REALITY, which a client-only build never creates.
type Conn struct{ *gotls.Conn }
`

// helpStub replaces the help texts of the command line, which upstream writes
// as text/template (see the top of this file for why that matters).
const helpStub = `package base

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// expand fills in the only piece of template language the commands of this
// cut-down build use in their texts.
func expand(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "{{.Exec}}", CommandEnv.Exec))
}

// Help implements the 'help' command.
func Help(w io.Writer, args []string) {
	cmd := RootCommand
	for _, arg := range args {
		var next *Command
		for _, sub := range cmd.Commands {
			if sub.Name() == arg {
				next = sub
			}
		}
		if next == nil {
			fmt.Fprintf(os.Stderr, "%s help %s: unknown help topic. Run '%s help'.\n", CommandEnv.Exec, strings.Join(args, " "), CommandEnv.Exec)
			SetExitStatus(2)
			Exit()
		}
		cmd = next
	}
	if len(cmd.Commands) > 0 {
		PrintUsage(w, cmd)
		return
	}
	fmt.Fprintf(w, "usage: %s\n\n%s\n", expand(cmd.UsageLine), expand(cmd.Long))
}

// PrintUsage prints usage of cmd to w
func PrintUsage(w io.Writer, cmd *Command) {
	fmt.Fprintf(w, "%s\n\nUsage:\n\n\t%s <command> [arguments]\n\nThe commands are:\n\n", expand(cmd.Long), expand(cmd.UsageLine))
	for _, sub := range cmd.Commands {
		fmt.Fprintf(w, "\t%-12s %s\n", sub.Name(), sub.Short)
	}
	fmt.Fprintf(w, "\nUse \"%s help <command>\" for more information about a command.\n", CommandEnv.Exec)
}

func buildCommandText(cmd *Command) {
	cmd.UsageLine = expand(cmd.UsageLine)
	cmd.Long = expand(cmd.Long)
}
`

var litePlan = []step{
	{
		Name: "protocols",
		Why:  "VMess, Trojan, Shadowsocks, Hysteria, Masque, Loopback, the DNS and HTTP outbounds and the VLESS inbound are never generated",
		Prune: []filePrune{
			{File: "core/creators.go", Ops: pruneOps{Key: creatorKeys(
				"hysteria.ServerConfig", "masque.ServerConfig", "shadowsocks.ServerConfig",
				"shadowsocks_2022.ServerConfig", "shadowsocks_2022.MultiUserServerConfig",
				"shadowsocks_2022.RelayServerConfig", "trojan.ServerConfig", "vmessinbound.Config",
				"vlessinbound.Config", "dns.Config", "http.ClientConfig", "hysteria.ClientConfig",
				"loopback.Config", "masque.ClientConfig", "shadowsocks.ClientConfig",
				"shadowsocks_2022.ClientConfig", "trojan.ClientConfig", "vmessoutbound.Config")}},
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
		Why:  "the router runs `xray version`, `run` and `run -test` only: no x25519/uuid/api/convert commands, no TOML or YAML configs (the api command alone pulled VMess, Trojan and Shadowsocks back in), and help texts that are not templates",
		Prune: []filePrune{
			{File: "main/main.go", Ops: pruneOps{
				Import: imp("main/commands/all"),
				Stmt:   []string{"all.Commands..."}}},
			{File: "infra/conf/serial/loader.go", Ops: pruneOps{
				Decl: []string{"DecodeTOMLConfig", "LoadTOMLConfig", "DecodeYAMLConfig", "LoadYAMLConfig"}}},
			{File: "infra/conf/serial/builder.go", Ops: pruneOps{Key: []string{`"yaml"`, `"toml"`}}},
			{File: "core/config.go", Ops: pruneOps{Key: []string{`"yaml"`, `"toml"`}}},
		},
		Write: []fileWrite{{File: "main/commands/base/help.go", Content: helpStub}},
	},
	{
		Name: "finalmask",
		Why:  "finalmask (fragment, noise, sudoku, xdns, udphop, salamander, realm with its STUN/UPnP/NAT libraries) is imported only by the config builder and never generated",
		Prune: []filePrune{
			{File: "infra/conf/transport_internet.go", Ops: pruneOps{
				Field: []string{"FinalMask"},
				If:    []string{"c.FinalMask != nil"}}},
			// freedom's deprecated "proxyProtocol" is translated into a finalmask
			{File: "infra/conf/xray.go", Ops: pruneOps{If: []string{"legacy.ProxyProtocol > 0"}}},
		},
		Remove: []string{"infra/conf/transport_finalmask.go"},
	},
	{
		Name: "transports",
		Why:  "mKCP, HTTPUpgrade, XDrive, Hysteria and Masque transports are never generated; tcp, ws, grpc, xhttp, tls and reality stay",
		Prune: []filePrune{
			{File: "core/transports.go", Ops: pruneOps{
				Key: []string{"kcp.ProtocolName", `"httpupgrade"`, `"hysteria"`, `"masque"`, `"xdrive"`}}},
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
		},
	},
	{
		Name: "client-only",
		Why:  "the router is always the client: its inbounds are plain local ones, so the listeners of ws, grpc and xhttp, the TLS and REALITY servers and the browser dialer have no use",
		Prune: []filePrune{
			{File: "transport/internet/raw/hub.go", Ops: pruneOps{
				Field:  []string{"tlsConfig", "realityConfig"},
				If:     []string{"v.tlsConfig != nil", "config != nil"},
				Rename: map[string]string{"ListenTCP": "listenPlainTCP"}}},
			{File: "transport/internet/reality/reality.go", Ops: pruneOps{Decl: []string{"Conn", "Conn.*", "Server"}}},
			{File: "transport/internet/reality/config.go", Ops: pruneOps{Decl: []string{"Config.GetREALITYConfig"}}},
			{File: "transport/internet/websocket/dialer.go", Ops: pruneOps{If: []string{"browser_dialer.HasBrowserDialer()"}}},
			{File: "transport/internet/splithttp/dialer.go", Ops: pruneOps{If: []string{"browser_dialer.HasBrowserDialer()"}}},
		},
		Remove: []string{
			"transport/internet/splithttp/browser_client.go", "transport/internet/splithttp/upload_queue.go",
		},
		Write: []fileWrite{
			{File: "transport/internet/raw/listen_plain.go", Content: rawListenStub},
			{File: "transport/internet/reality/server_stub.go", Content: realityConnStub},
			{File: "transport/internet/websocket/hub.go", Content: listenStub("websocket", "ListenWS")},
			{File: "transport/internet/grpc/hub.go", Content: listenStub("grpc", "Listen")},
			{File: "transport/internet/splithttp/hub.go", Content: listenStub("splithttp", "ListenXH")},
		},
	},
	{
		Name: "apps",
		Why:  "xray's own gRPC API, metrics, observatory, geodata updates and FakeDNS: our config has only log + inbounds + outbounds",
		Prune: []filePrune{
			{File: "core/creators.go", Ops: pruneOps{
				Decl: []string{"CommandServiceCreator", "CommandServices", "commandCreator"}}},
			{File: "core/xray.go", Ops: pruneOps{
				Field: []string{"version", "fakeDNS", "fakePools", "observer", "burst", "preferBurst",
					"geodata", "commander", "metrics"},
				Case: []string{"*version.Config", "*fakedns.FakeDnsPool", "*fakedns.FakeDnsPoolMulti",
					"*observatory.Config", "*burst.Config", "*geodata.Config", "*commander.Config",
					"*metrics.Config", "apps.fakeDNS != nil", "apps.fakePools != nil"},
				If: []string{"apps.version != nil", "apps.fakeDNS != nil", "apps.observer != nil",
					"apps.burst != nil", "apps.geodata != nil", "apps.commander != nil", "apps.metrics != nil"},
			}},
			{File: "infra/conf/xray.go", Ops: appFields("API", "Metrics", "FakeDNS", "Observatory",
				"BurstObservatory", "Version", "Geodata")},
		},
		Remove: []string{
			"infra/conf/api.go", "infra/conf/metrics.go", "infra/conf/observatory.go",
			"infra/conf/version.go", "infra/conf/geodata.go", "infra/conf/fakedns.go",
			"infra/conf/init.go", // only registers the FakeDNS post-processing stage
		},
	},
	{
		Name: "routing",
		Why:  "we never write a \"routing\" section (the first outbound is the default), but the runtime always holds a router, and the real one links the rule matchers, balancers and the Lua engine, whose bindings for geodata and the log go with it",
		Prune: []filePrune{
			{File: "core/xray.go", Ops: pruneOps{
				Field: []string{"router"},
				Case:  []string{"*router.Config"},
				If:    []string{"apps.router != nil"}}},
			{File: "infra/conf/xray.go", Ops: appFields("RouterConfig")},
		},
		Remove: []string{
			"infra/conf/router.go", "infra/conf/router_strategy.go",
			"app/router/balancing.go", "app/router/balancing_override.go", "app/router/condition.go",
			"app/router/config.go", "app/router/config.pb.go", "app/router/dns_context.go",
			"app/router/lua.go", "app/router/script.go", "app/router/strategy_leastload.go",
			"app/router/strategy_leastping.go", "app/router/strategy_random.go", "app/router/webhook.go",
			"app/router/weight.go", "common/geodata/lua.go", "common/log/lua.go",
		},
		Write: []fileWrite{{File: "app/router/router.go", Content: routerStub}},
	},
	{
		Name: "dns",
		Why:  "xray's own DNS client/server (app/dns): without a \"dns\" section the core uses the system resolver, and the TUN inbound's optional system-DNS takeover, the other user of it, is dropped by the stub below",
		Prune: []filePrune{
			{File: "core/xray.go", Ops: pruneOps{
				Field: []string{"dns"},
				Case:  []string{"*dns.Config"},
				Else:  []string{"apps.dns != nil"}}},
			{File: "infra/conf/xray.go", Ops: appFields("DNSConfig")},
		},
		Remove: []string{"infra/conf/dns.go"},
		Write:  []fileWrite{{File: "proxy/tun/tun_system_dns.go", Content: tunSystemDNSStub}},
	},
}
