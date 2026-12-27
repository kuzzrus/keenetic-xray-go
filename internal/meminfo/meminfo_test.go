package meminfo

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func setMeminfo(t *testing.T, text string) {
	t.Helper()
	old := path
	t.Cleanup(func() { path = old })
	path = filepath.Join(t.TempDir(), "meminfo")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRead(t *testing.T) {
	if runtime.GOOS == "linux" {
		if total, avail, err := Read(); err != nil || total <= 0 || avail <= 0 || avail > total {
			t.Errorf("of this machine: Read() = %d, %d, %v", total, avail, err)
		}
	}
	setMeminfo(t, "MemTotal:         120548 kB\nMemFree:           76128 kB\nMemAvailable:      89824 kB\nBuffers:               0 kB\n")
	total, avail, err := Read()
	if err != nil || total != 120548<<10 || avail != 89824<<10 {
		t.Errorf("Read() = %d, %d, %v", total, avail, err)
	}
}

func TestSmall(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"128 MB", "MemTotal:         120548 kB\n", true},
		{"256 MB", "MemTotal:         250880 kB\n", false},
		{"512 MB", "MemTotal:         497612 kB\n", false},
		{"no such line", "MemFree: 1 kB\n", false},
		{"nonsense", "MemTotal: a lot\n", false},
	} {
		setMeminfo(t, tc.text)
		if got := Small(); got != tc.want {
			t.Errorf("%s: Small() = %v, want %v", tc.name, got, tc.want)
		}
	}
	path = filepath.Join(t.TempDir(), "none")
	if Small() {
		t.Error("a machine without /proc/meminfo counts as small")
	}
}
