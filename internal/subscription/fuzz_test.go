package subscription

import (
	"encoding/base64"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// What a subscription server answers with is not ours to choose, and it is
// saved as it is parsed. Whatever comes, what comes out can be saved.
func FuzzParse(f *testing.F) {
	list := "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&sni=cdn.example.com&path=%2Fws#one\n" +
		"naive+https://u:p@naive.example.com:8443#two\n" +
		"vmess://skipped\n\n" +
		"vless://uuid@10.0.0.1:443?type=grpc&security=reality&pbk=KEY&sid=ID&serviceName=svc#three\r\n"
	f.Add([]byte(list))
	f.Add([]byte(base64.StdEncoding.EncodeToString([]byte(list))))
	f.Add([]byte(base64.RawURLEncoding.EncodeToString([]byte(list))))
	f.Add([]byte("vless://u@h:99999?type=h2&security=xtls&extra=%7B%22a%22%3A1%7D#x"))
	f.Add([]byte("vpn://AAAA"))
	f.Fuzz(func(t *testing.T, body []byte) {
		profiles, _ := Parse(Decode(body))
		cfg := config.Default()
		cfg.Profiles = profiles
		cfg.PrimaryIndex, cfg.BackupIndex = -1, -1
		if err := cfg.Validate(); err != nil {
			t.Errorf("what was parsed cannot be saved: %v", err)
		}
	})
}
