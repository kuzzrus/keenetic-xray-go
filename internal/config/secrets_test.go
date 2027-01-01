package config

import (
	"slices"
	"testing"
)

// Secrets is what has to be kept out of a text that leaves the router; what
// Redacted hides only to keep a bundle anonymous is not in it.
func TestConfig_Secrets(t *testing.T) {
	cfg := Default()
	cfg.Profiles = []Profile{
		{UUID: "uuid-1", PublicKey: "public-key", ShortID: "short-id", User: "user-name", Password: "password-1"},
		{UUID: "uuid-1", Password: "pw"}, // the same UUID once; a password too short to cut out
		{AWG: &AmneziaWGParams{PrivateKey: "awg-private", PeerPublicKey: "awg-peer-public", PresharedKey: "awg-psk", HeaderProtectionKey: "awg-hpk"}},
	}
	cfg.WGTransport.XraySecretKey = "wg-secret"
	cfg.WGTransport.XrayPublicKey = "wg-public"
	cfg.WGTransport.PSK = "wg-psk"
	cfg.RCI.Token = "rci-token"

	got := cfg.Secrets()
	want := []string{"uuid-1", "password-1", "awg-private", "awg-psk", "awg-hpk", "wg-secret", "wg-psk", "rci-token"}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("%q is not among the secrets: %q", w, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("secrets = %q, want just %q", got, want)
	}
	for i := 1; i < len(got); i++ {
		if len(got[i]) > len(got[i-1]) {
			t.Errorf("not longest first: %q", got)
		}
	}
	if len((&Config{}).Secrets()) != 0 {
		t.Error("a config with nothing in it has secrets")
	}
}
