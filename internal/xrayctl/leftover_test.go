package xrayctl

import "testing"

func TestParseStat(t *testing.T) {
	const tail = " 1 70 70 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 9 0 912345 1 2 3"
	for _, tc := range []struct {
		line, state string
		want        procStat
	}{
		{"83 (xray) S" + tail, "S", procStat{name: "xray", parent: 1, started: "912345"}},
		{"83 (a) b (c) R" + tail, "R", procStat{name: "a) b (c", parent: 1, started: "912345"}},
		{"83 (xray) Z" + tail, "Z", procStat{name: "xray", parent: 1, started: "912345"}},
		{"83 (xray) S 1 70", "", procStat{}},
		{"83 xray S" + tail, "", procStat{}},
		{"", "", procStat{}},
	} {
		if got, state := parseStat(tc.line); got != tc.want || state != tc.state {
			t.Errorf("parseStat(%q) = %+v, %q, want %+v, %q", tc.line, got, state, tc.want, tc.state)
		}
	}
}
