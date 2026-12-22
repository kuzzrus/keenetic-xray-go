package config

import (
	"encoding/json"
	"testing"
)

// xray v26.12.22 refuses the nested outbound settings and warns that the
// "blackhole" outbound is next to go: no config this package writes may hold
// either, whatever the profile.
func TestGeneratedConfigs_UseNothingTheNewCoreDropped(t *testing.T) {
	for _, c := range coreCheckConfigs(t) {
		t.Run(c.name, func(t *testing.T) {
			data, err := GenerateXrayConfig(c.opts)
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Outbounds []struct {
					Tag, Protocol string
					Settings      map[string]any
				}
			}
			if err := json.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Outbounds) == 0 || cfg.Outbounds[0].Tag != "proxy" {
				t.Fatalf("the first outbound is not the proxy: %s", data)
			}
			for _, o := range cfg.Outbounds {
				if o.Protocol == "blackhole" {
					t.Error("a blackhole outbound: deprecated upstream, and nothing routes to it")
				}
				for _, k := range []string{"vnext", "servers"} {
					if _, ok := o.Settings[k]; ok {
						t.Errorf("%s outbound has the nested %q settings", o.Protocol, k)
					}
				}
			}
		})
	}
}

func TestGenerateXrayConfig_FlowGoesIntoTheFlatSettings(t *testing.T) {
	p := validProfile()
	p.Security, p.PublicKey, p.SNI, p.Flow = "reality", "sn7zfb64HrkjCHh_Nrl2bTFQtWzEZMKTSPcoKV0HP_w", "www.example.com", "xtls-rprx-vision"
	data, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: 1080, Outbound: p})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []struct{ Settings map[string]any }
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Outbounds[0].Settings["flow"]; got != "xtls-rprx-vision" {
		t.Errorf("flow = %v, want it next to the id", got)
	}
}
