package xraycore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestCachedVersion_AsksOncePerFile covers what may and may not start the
// core: the same file never twice, a different file at the same path always.
func TestCachedVersion_AsksOncePerFile(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "xray")
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(bin, "one")

	runs := 0
	answer, fail := "Xray 1", error(nil)
	read := func(string) (string, error) { runs++; return answer, fail }
	want := func(step, line string, wantRuns int) {
		t.Helper()
		got, err := cachedVersion(bin, read)
		if err != nil || got != line {
			t.Fatalf("%s: got %q, %v; want %q", step, got, err, line)
		}
		if runs != wantRuns {
			t.Fatalf("%s: the core was started %d times, want %d", step, runs, wantRuns)
		}
	}

	want("first call", "Xray 1", 1)
	answer = "Xray 2"
	want("same file", "Xray 1", 1)

	// An update renames a new file over the old one. Same size and same
	// modification time on purpose: it is still another file.
	st, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	write(bin+".tmp", "two")
	if err := os.Chtimes(bin+".tmp", st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(bin+".tmp", bin); err != nil {
		t.Fatal(err)
	}
	want("renamed over", "Xray 2", 2)

	// Rewritten in place: same file, other content.
	answer = "Xray 3"
	write(bin, "three")
	want("rewritten in place", "Xray 3", 3)
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(bin, later, later); err != nil {
		t.Fatal(err)
	}
	answer = "Xray 4"
	want("touched", "Xray 4", 4)

	// A failure is reported, and neither remembered nor papered over with the
	// previous answer.
	write(bin, "broken")
	fail = errors.New("cannot allocate memory")
	for i := 0; i < 2; i++ {
		if got, err := cachedVersion(bin, read); err == nil {
			t.Fatalf("a core that does not start answered %q", got)
		}
	}
	if runs != 6 {
		t.Fatalf("the core was started %d times, want 6: a failure must be retried", runs)
	}
	fail, answer = nil, "Xray 5"
	want("after a failure", "Xray 5", 7)

	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	if got, err := cachedVersion(bin, read); err == nil {
		t.Fatalf("a missing core answered %q", got)
	}
}
