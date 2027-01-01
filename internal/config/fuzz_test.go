package config

import (
	"encoding/base64"
	"testing"
)

// A share link is pasted in by hand, sent to the bot, or comes from a
// subscription server. Whatever it is, reading it ends in a profile or an
// error, and a profile has somewhere to connect to.
func FuzzParseProfileURI(f *testing.F) {
	for _, s := range []string{
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=none#My%20Server",
		"vless://uuid-1@1.2.3.4:8443?type=ws&security=tls&sni=cdn.example.com&fp=chrome&path=%2Fws&host=cdn.example.com&alpn=h2,http/1.1#ws-tls",
		"vless://uuid-2@[2001:db8::1]:443?type=grpc&security=reality&pbk=PUBKEY&sid=SHORTID&spx=%2F&flow=xtls-rprx-vision&serviceName=grpcsvc#reality-grpc",
		"vless://uuid-6@cdn.example.net:443?type=xhttp&security=tls&path=%2Fxhttp&mode=stream-up&extra=%7B%22xmux%22%3A%7B%7D%7D#xhttp",
		"naive+https://alice:s3cret@naive.example.com:8443#My%20Naive",
		"naive+quic://u:p@h",
		"vpn://" + base64.RawStdEncoding.EncodeToString([]byte(testAWGConf)),
		"vpn://not valid base64!!",
		"  vless://u@h  ",
		"ss://whatever",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		p, err := ParseProfileURI(raw)
		if err != nil {
			return
		}
		if p.Address == "" {
			t.Errorf("a profile with nowhere to connect to: %+v", p)
		}
		if p.Remark == "" {
			t.Errorf("a profile with no name to show: %+v", p)
		}
		_ = p.Validate() // to the end, whatever it says
	})
}
