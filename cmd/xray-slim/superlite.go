package main

// The superlite flavor: VLESS over TCP and XHTTP, with TLS or REALITY, and
// nothing else -- less than half of the full core. Unlike the lite cuts, these
// take away things keenetic-xray can ask for, so every one of them has to end in
// a refused config (`xray run -test` fails), never in a tunnel that looks up and
// carries nothing: a protocol or transport taken out of the tables below is
// refused by the config loader itself, and what hides inside a transport is
// refused by streamConfigStub. TestGeneratedConfigsPassCoreTest in
// internal/config holds the matching list of what must be refused.
//
// What stays besides VLESS: the socks, http and dokodemo-door inbounds, the
// wireguard one (the router's own WireGuard interface, see internal/keenetic),
// the socks outbound (a NaiveProxy profile is one, with the naive process behind
// it) and freedom.
//
// A router that has the tag already does not fetch it again. For a change here to
// reach it, raise SUPERLITE_REVISION in packaging/xray-core/build-lite.sh and have
// internal/xraycore replace the builds before (FirstSuperlite is such a rule).

// streamConfigStub wraps StreamConfig.Build of infra/conf.
const streamConfigStub = `package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

// Build of a cut-down build refuses the stream settings whose implementation is
// not compiled in, so that such a config fails to load instead of failing to
// connect.
func (c *StreamConfig) Build() (*internet.StreamConfig, error) {
	config, err := c.build()
	if err != nil || c.TLSSettings == nil || !strings.EqualFold(c.Security, "tls") {
		return config, err
	}
	if alpn := c.TLSSettings.ALPN; config.ProtocolName == "xhttp" && alpn != nil && len(*alpn) == 1 && (*alpn)[0] == "h3" {
		return nil, errors.New("XHTTP over HTTP/3 (alpn h3) is not available in this build")
	}
	if strings.Contains(c.TLSSettings.ECHConfigList, "://") {
		return nil, errors.New("looking up an ECH config in DNS is not available in this build")
	}
	return config, nil
}
`

// echStub replaces transport/internet/tls/ech.go: the client half with a ready
// config list. The look-up in DNS brings a DNS library and an HTTP client.
const echStub = `package tls

import (
	"crypto/tls"
	"encoding/base64"

	"github.com/xtls/xray-core/common/errors"
)

// ApplyECH of a cut-down build takes a ready ECH config list only (infra/conf
// refuses the others).
func ApplyECH(c *Config, config *tls.Config) error {
	if len(c.EchConfigList) == 0 {
		return nil
	}
	list, err := base64.StdEncoding.DecodeString(c.EchConfigList)
	if err != nil || len(list) == 0 {
		config.EncryptedClientHelloConfigList = []byte{1, 1, 4, 5, 1, 4} // as upstream: an invalid one makes the connection fail
		return errors.New("Failed to unmarshal ECHConfigList: ", err)
	}
	config.EncryptedClientHelloConfigList = list
	return nil
}
`

var superliteCuts = []step{
	{
		Name: "wireguard outbound",
		Why:  "no AmneziaWG profiles; the inbound is the in-router WireGuard transport and stays",
		Prune: []filePrune{
			{File: "core/creators.go", Ops: pruneOps{Elem: []string{"(*wireguard.Handler, error)"}}},
			{File: "infra/conf/xray.go", Ops: pruneOps{Elem: []string{"WireGuardConfig{IsClient: true}"}}},
		},
	},
	{
		Name: "tun",
		Why:  "no OpkgTun transport",
		Prune: []filePrune{
			{File: "core/creators.go", Ops: pruneOps{Key: creatorKeys("tun.Config")}},
			{File: "infra/conf/xray.go", Ops: pruneOps{Key: []string{`"tun"`}}},
		},
		Remove: []string{"infra/conf/tun.go"},
	},
	{
		Name: "grpc and websocket",
		Why:  "no gRPC and WebSocket transports, each with a library of its own",
		Prune: []filePrune{
			{File: "core/transports.go", Ops: pruneOps{Key: []string{`"grpc"`, `"websocket"`}}},
			{File: "infra/conf/transport_internet.go", Ops: pruneOps{
				Case:  []string{`"grpc"`, `"websocket"`},
				Field: []string{"GRPCSettings", "WSSettings"},
				If:    []string{"c.GRPCSettings != nil", "c.WSSettings != nil"}}},
			{File: "infra/conf/transport_method.go", Ops: pruneOps{Decl: []string{
				"GRPCConfig", "GRPCConfig.*", "WebSocketConfig", "WebSocketConfig.*"}}},
		},
	},
	{
		Name: "http3 and ech look-up",
		Why:  "XHTTP over HTTP/3 is the only user of the QUIC library, and looking an ECH config up in DNS the only one of the DNS library",
		Prune: []filePrune{
			{File: "transport/internet/splithttp/dialer.go", Ops: pruneOps{Case: []string{`"3"`}}},
			{File: "transport/internet/splithttp/client.go", Ops: pruneOps{
				Stmt: []string{"transport.(*http3.Transport)", "transport := c.client.Transport"}}},
			{File: "infra/conf/transport_internet.go", Ops: pruneOps{
				Rename: map[string]string{"StreamConfig.Build": "build"}}},
		},
		Write: []fileWrite{
			{File: "infra/conf/transport_internet_cut.go", Content: streamConfigStub},
			{File: "transport/internet/tls/ech.go", Content: echStub},
		},
	},
}
