package config

import (
	"cmp"
	"encoding/json"
	"fmt"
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
		var download struct {
			Security string `json:"security"`
			TLS      struct {
				ALPN json.RawMessage `json:"alpn"`
				ECH  string          `json:"echConfigList"`
			} `json:"tlsSettings"`
		}
		if json.Unmarshal(xhttpDownload(p.XHTTPExtra), &download) != nil || !strings.EqualFold(download.Security, "tls") {
			return ""
		}
		if onlyH3(stringOrList(download.TLS.ALPN)) {
			return superliteNoH3
		}
		if strings.Contains(download.TLS.ECH, "://") {
			return SuperliteNoECH
		}
	}
	return ""
}

// xhttpDownload is the "downloadSettings" that xray takes from a profile's
// `extra`, nil when there is none: a stream of its own for the download half.
// An `extra` may hold an "extra" again, and xray then reads that one and nothing
// beside it but host, path and mode (SplitHTTPConfig.Build).
func xhttpDownload(extra json.RawMessage) json.RawMessage {
	var outer struct {
		Extra    json.RawMessage `json:"extra"`
		Download json.RawMessage `json:"downloadSettings"`
	}
	if json.Unmarshal(extra, &outer) != nil {
		return nil
	}
	download := outer.Download
	if outer.Extra != nil {
		var inner struct {
			Download json.RawMessage `json:"downloadSettings"`
		}
		if json.Unmarshal(outer.Extra, &inner) != nil {
			return nil // not an object: xray refuses the config
		}
		download = inner.Download
	}
	if string(download) == "null" {
		return nil
	}
	return download
}

// validateXHTTPDownload refuses a download stream that xray takes into its
// config and then panics on, the whole process, at the first connection
// (transport/internet/splithttp/dialer.go: `dest2 := *memory2.Destination //
// just panic`, and the type assertion a few lines on): one without an address,
// or one whose transport is not XHTTP -- which it is not when none is named,
// the default being raw. `run -test` passes both. The rest of the stream is
// xray's to refuse, which it does with an error.
func validateXHTTPDownload(extra json.RawMessage) error {
	var download struct {
		Address string `json:"address"`
		Method  string `json:"method"`
		Network string `json:"network"`
	}
	raw := xhttpDownload(extra)
	if raw == nil || json.Unmarshal(raw, &download) != nil {
		return nil
	}
	if download.Address == "" {
		return fmt.Errorf("xhttp_extra: downloadSettings has no address (xray crashes at the first connection)")
	}
	switch network := strings.ToLower(cmp.Or(download.Method, download.Network)); network {
	case "xhttp", "splithttp":
		return nil
	default:
		return fmt.Errorf("xhttp_extra: downloadSettings network is %q, must be xhttp (xray crashes at the first connection)", network)
	}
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
