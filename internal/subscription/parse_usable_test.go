package subscription

import (
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// A subscription is saved as it is parsed, and a config with one profile that
// does not validate is not saved at all. An entry that reads as a link and
// cannot be used -- a transport Xray has removed, a port that is no port --
// used to be taken, and the refresh failed on it from then on, for every other
// server of the list too.
func TestParse_AnEntryThatCannotBeUsedDoesNotLoseTheRest(t *testing.T) {
	input := []byte(strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=tcp&security=none#good",
		"vless://11111111-2222-3333-4444-555555555555@b.example.com:443?type=h2&security=tls#a-transport-xray-removed",
		"vless://11111111-2222-3333-4444-555555555555@c.example.com:99999?type=tcp&security=none#no-such-port",
		"vless://11111111-2222-3333-4444-555555555555@d.example.com:0?type=tcp&security=none#port-zero",
		"vless://11111111-2222-3333-4444-555555555555@e.example.com:443?type=tcp&security=xtls#a-security-nobody-has",
		"vless://11111111-2222-3333-4444-555555555555@f.example.com:443?type=tcp&security=reality#reality-without-a-key",
		"naive+https://u:p@g.example.com:8443#good-too",
	}, "\n"))

	profiles, warnings := Parse(input)
	if len(profiles) != 2 || profiles[0].Remark != "good" || profiles[1].Remark != "good-too" {
		t.Fatalf("profiles = %+v, want the two that can be used", profiles)
	}
	if len(warnings) != 5 {
		t.Errorf("%d warnings, want one for each of the 5 left out: %q", len(warnings), warnings)
	}
	for _, w := range warnings {
		if strings.Contains(w, "11111111-2222") {
			t.Errorf("a warning goes to the chat and the log, and this one has the UUID in it: %q", w)
		}
	}

	cfg := config.Default()
	cfg.Profiles, cfg.PrimaryIndex, cfg.BackupIndex = profiles, 0, 1
	if err := cfg.Validate(); err != nil {
		t.Errorf("what was parsed cannot be saved: %v", err)
	}
}
