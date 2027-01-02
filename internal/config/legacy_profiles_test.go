package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func legacyPool(t *testing.T, spare Profile) (string, *Config) {
	t.Helper()
	c := Default()
	c.Profiles = []Profile{named("primary"), named("unrelated"), spare}
	c.PrimaryIndex, c.BackupIndex = 0, 0
	path := filepath.Join(t.TempDir(), "config.json")
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, mustLoad(t, path)
}

func TestLegacyInactiveProfile_SavesUnrelatedEditsOnly(t *testing.T) {
	jc, dns, xhttp := validAWGProfile(), validAWGProfile(), validProfile()
	jc.AWG.Jc = "129"
	dns.AWG.DNS = []string{"local"}
	xhttp.Network = "xhttp"
	xhttp.XHTTPExtra = json.RawMessage(`{"downloadSettings":{"network":"xhttp"}}`)
	for name, spare := range map[string]Profile{"jc": jc, "local": dns, "xhttp": xhttp} {
		t.Run(name, func(t *testing.T) {
			path, cfg := legacyPool(t, spare)
			if spare.Validate() == nil || cfg.Validate() == nil {
				t.Fatal("strict validation let an unsupported profile through")
			}
			cfg = cfg.Clone()
			cfg.Proxy0.Enabled = false
			cfg.Profiles = append(cfg.Profiles[:1], cfg.Profiles[2:]...)
			if err := cfg.Save(path); err != nil {
				t.Fatal(err)
			}
			got := mustLoad(t, path)
			if got.Proxy0.Enabled || len(got.Profiles) != 2 || got.Profiles[1].Validate() == nil {
				t.Fatal("unrelated change was lost or the incompatible profile was silently rewritten")
			}
			if err := cfg.Save(path); err != nil {
				t.Fatalf("second save: %v", err)
			}
			if err := cfg.Save(filepath.Join(t.TempDir(), "copy.json")); err == nil {
				t.Fatal("incompatible profile exported to another file")
			}
			for action, edit := range map[string]func(*Config){
				"primary":               func(c *Config) { c.PrimaryIndex = 1 },
				"backup":                func(c *Config) { c.BackupIndex = 1 },
				"edit":                  func(c *Config) { c.Profiles[1].Remark += " edited" },
				"duplicate":             func(c *Config) { c.Profiles = append(c.Profiles, c.Profiles[1]) },
				"other invalid setting": func(c *Config) { c.Proxy0.Protocol = "bad" },
			} {
				attempt := cfg.Clone()
				edit(attempt)
				if err := attempt.Save(path); err == nil {
					t.Fatalf("allowed %s", action)
				}
			}
			cfg.Profiles = cfg.Profiles[:1]
			if err := cfg.Save(path); err != nil {
				t.Fatalf("removing a legacy profile: %v", err)
			}
			cfg.Profiles = append(cfg.Profiles, spare)
			if err := cfg.Save(path); err == nil {
				t.Fatal("reimported the legacy profile")
			}
		})
	}
}

func TestLegacyInactiveProfile_StillChecksSecretsAndConcurrentEdits(t *testing.T) {
	spare := validAWGProfile()
	spare.AWG.Jc = "129"
	path, cfg := legacyPool(t, spare)
	copy := cfg.Clone()
	copy.Profiles[2].AWG.PrivateKey = "another-key"
	if err := copy.Save(path); err == nil {
		t.Fatal("same ImportKey allowed a change to an invalid profile")
	}
	fixed := cfg.Clone()
	fixed.Profiles[2].AWG.Jc = "5"
	fixed.BackupIndex = 2
	if err := fixed.Save(path); err != nil {
		t.Fatalf("fixing the profile: %v", err)
	}
	if err := cfg.Save(path); !errors.Is(err, ErrChangedMeanwhile) {
		t.Fatalf("stale config save: %v", err)
	}
}

func TestLegacyInactiveProfile_NoExceptionForUnrelatedErrors(t *testing.T) {
	p := validAWGProfile()
	p.AWG.PeerPublicKey = ""
	path, cfg := legacyPool(t, p)
	if err := cfg.Save(path); err == nil {
		t.Fatal("unrelated invalid record carried over")
	}
}
