package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/knownranges"
)

// `transport show` runs in a process of its own, where nobody has loaded the
// table: it said "известных диапазонов 0" next to a daemon that had thousands.
func TestKnownRangesCount(t *testing.T) {
	knownranges.SetCurrent(nil)
	t.Cleanup(func() { knownranges.SetCurrent(nil) })

	cache := filepath.Join(t.TempDir(), "known-ranges.txt")
	t.Setenv("KEENETIC_XRAY_KNOWN_RANGES_CACHE", cache)
	if got := knownRangesCount(); got != 0 {
		t.Errorf("no table and no cache: %d ranges, want 0", got)
	}

	if err := os.WriteFile(cache, []byte("# a comment\n192.0.2.0/24\n198.51.100.0/24\n2001:db8::/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := knownRangesCount(); got != 2 {
		t.Errorf("the daemon's cache on disk: %d ranges, want the 2 IPv4 ones", got)
	}

	// In the daemon itself the table is what counts.
	knownranges.SetCurrent(knownranges.Parse("203.0.113.0/24\n"))
	if got := knownRangesCount(); got != 1 {
		t.Errorf("with a table loaded: %d ranges, want 1", got)
	}
}
