package config

import "encoding/json"

// SuperliteLacks names what p needs and the superlite xray-core build does not
// have, or "" when that build can run p. cmd/xray-slim/superlite.go makes the
// cuts; TestGeneratedConfigsPassCoreTest holds this list against the real
// binary, in both directions. A core asked for something it lacks refuses the
// whole config, which means no tunnel, so whoever puts a superlite core under a
// profile, or a profile on a superlite core, has to ask here first.
func (p *Profile) SuperliteLacks() string {
	switch p.Protocol {
	case "":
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
		const h3 = "XHTTP/3 (alpn h3)"
		if p.Security == "tls" && onlyH3(p.ALPN) {
			return h3
		}
		// `extra` can send the download through a second server of its own
		var extra struct {
			Download struct {
				Security string `json:"security"`
				TLS      struct {
					ALPN []string `json:"alpn"`
				} `json:"tlsSettings"`
			} `json:"downloadSettings"`
		}
		if json.Unmarshal(p.XHTTPExtra, &extra) == nil && extra.Download.Security == "tls" && onlyH3(extra.Download.TLS.ALPN) {
			return h3
		}
	}
	return ""
}

// onlyH3 is xray's own rule for speaking XHTTP over HTTP/3: with anything else
// in the list it uses HTTP/2.
func onlyH3(alpn []string) bool { return len(alpn) == 1 && alpn[0] == "h3" }
