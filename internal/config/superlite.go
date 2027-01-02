package config

import (
	"encoding/json"
	"strings"
)

// What the superlite core lacks where its plain name is not enough for every
// language (the bot words these itself): a transport SuperliteBlocker reports,
// one that only the first build did not have (xraycore.FirstSuperlite), and one
// of SuperliteLacks.
const (
	SuperliteNoTun = "TUN transport"
	SuperliteNoWG  = "WireGuard transport"
	SuperliteNoECH = "ECH look-up in DNS"
)

const superliteNoH3 = "XHTTP/3 (alpn h3)"

// SuperliteBlocker says why this router cannot run the superlite xray-core
// build as it is configured now: what is missing there, and the remark of the
// active profile that needs it, "" for a transport. Both are "" when it can.
func (c *Config) SuperliteBlocker() (lacks, profile string) {
	for _, p := range []*Profile{c.Primary(), c.Backup()} {
		if p != nil {
			if l := p.SuperliteLacks(); l != "" {
				return l, p.Remark
			}
		}
	}
	if c.TunTransport.Enabled {
		return SuperliteNoTun, ""
	}
	return "", ""
}

// SuperliteLacks names what p needs and the superlite xray-core build does not
// have, or "" when that build can run p. cmd/xray-slim/superlite.go makes the
// cuts; TestGeneratedConfigsPassCoreTest holds this list against the real
// binary, in both directions. A core asked for something it lacks refuses the
// whole config, which means no tunnel, so whoever puts a superlite core under a
// profile, or a profile on a superlite core, has to ask here first.
func (p *Profile) SuperliteLacks() string {
	switch p.Protocol {
	case "", "vless": // Validate and the generator take both for VLESS
	case "amneziawg":
		return "AmneziaWG"
	default: // naive: a process of its own, xray only reaches it over socks
		return ""
	}
	switch p.Network {
	case "ws":
		return "WebSocket"
	case "grpc":
		return "gRPC"
	case "xhttp":
		if p.Security == "tls" && onlyH3(p.ALPN) {
			return superliteNoH3
		}
		// `extra` can send the download through a second server of its own, and
		// reaches xray as it is
		var extra struct {
			Download struct {
				Security string `json:"security"`
				TLS      struct {
					ALPN json.RawMessage `json:"alpn"`
					ECH  string          `json:"echConfigList"`
				} `json:"tlsSettings"`
			} `json:"downloadSettings"`
		}
		if json.Unmarshal(p.XHTTPExtra, &extra) != nil || !strings.EqualFold(extra.Download.Security, "tls") {
			return ""
		}
		if onlyH3(stringOrList(extra.Download.TLS.ALPN)) {
			return superliteNoH3
		}
		if strings.Contains(extra.Download.TLS.ECH, "://") {
			return SuperliteNoECH
		}
	}
	return ""
}

// onlyH3 is xray's own rule for speaking XHTTP over HTTP/3: with anything else
// in the list it uses HTTP/2.
func onlyH3(alpn []string) bool { return len(alpn) == 1 && alpn[0] == "h3" }

// stringOrList reads a JSON list of strings the way xray does, which also takes
// one comma-separated string.
func stringOrList(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.Split(s, ",")
	}
	return nil
}
