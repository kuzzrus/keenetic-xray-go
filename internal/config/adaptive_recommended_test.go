package config

import (
	"strings"
	"testing"
)

func TestAdaptiveTunedRU(t *testing.T) {
	const names = "узнавание сайтов по имени (L7 SNI) откл"
	for _, c := range []struct {
		a     AdaptiveRouteConfig
		l7sni bool
		want  string
	}{
		{AdaptiveRouteConfig{}, true, ""},
		{AdaptiveRouteConfig{}, false, names},
		{AdaptiveRouteConfig{OKTTLHours: 6, BlockThreshold: 4, KnownRangeMaxWidthBits: 18}, true, ""}, // the defaults, by hand
		{AdaptiveRouteConfig{Port: 12099, LANSubnet: "192.168.7.0/24", DisableRussianExclusion: true}, true, ""},
		{AdaptiveRouteConfig{OKTTLHours: 24, BlockThreshold: 8, KnownRangeMaxWidthBits: 24, DisableDirectCheck: true, DisableNames: true}, false,
			"TTL 24 ч, блок 8, потолок /24, проверка напрямую откл, память на сайты откл, " + names},
		{AdaptiveRouteConfig{BlockThreshold: -1, KnownRangeMaxWidthBits: 24}, true, "блок откл"},
	} {
		cfg := &Config{AdaptiveRoute: c.a, L7SNI: L7SNIConfig{Enabled: c.l7sni}}
		if got := strings.Join(cfg.AdaptiveTunedRU(), ", "); got != c.want {
			t.Errorf("%+v, L7 SNI %v: %q, want %q", c.a, c.l7sni, got, c.want)
		}
		if left := c.a.Recommended().TunedRU(); len(left) > 0 {
			t.Errorf("%+v: Recommended still has %v", c.a, left)
		}
	}
}

// What fits the program to the router is not a matter of taste.
func TestAdaptiveRecommended_KeepsWhatDependsOnTheRouter(t *testing.T) {
	keep := AdaptiveRouteConfig{Enabled: true, Port: 12099, LANSubnet: "192.168.7.0/24", DisableRussianExclusion: true}
	tuned := keep
	tuned.OKTTLHours, tuned.BlockThreshold, tuned.KnownRangeMaxWidthBits = 24, -1, 24
	tuned.DisableDirectCheck, tuned.DisableNames = true, true
	if got := tuned.Recommended(); got != keep {
		t.Errorf("got %+v, want %+v", got, keep)
	}
}
