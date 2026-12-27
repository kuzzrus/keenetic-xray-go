package main

import (
	"slices"
	"testing"
)

// xray gets a memory limit on a router with 128 MB of RAM, unless somebody has
// set one for the daemon.
func TestCoreEnv(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lowRAM bool
		set    string
		want   []string
	}{
		{"128 MB", true, "", []string{"GOMEMLIMIT=24MiB"}},
		{"more", false, "", nil},
		{"set by hand", true, "40MiB", nil},
	} {
		orig := lowRAM
		lowRAM = func() bool { return tc.lowRAM }
		t.Setenv("GOMEMLIMIT", tc.set)
		got := daemonPaths().Env
		lowRAM = orig
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
