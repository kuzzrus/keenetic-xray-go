package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.json")
	if err := Write(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "two\n" {
		t.Errorf("content %q, %v, want the second write", got, err)
	}
	if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Errorf("mode %v, %v, want 0600", fi.Mode().Perm(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// What os.WriteFile cannot do: the old file is never written into. A second
// name for it still reads the old content after the replacement -- with
// os.WriteFile, which empties the file and fills it again, it reads the new,
// and at the wrong moment nothing at all.
func TestWrite_NeverWritesIntoTheOldFile(t *testing.T) {
	dir := t.TempDir()
	path, kept := filepath.Join(dir, "secret.json"), filepath.Join(dir, "kept")
	if err := Write(path, []byte("the token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, kept); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if err := Write(path, []byte("another token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(kept); err != nil || string(got) != "the token\n" {
		t.Errorf("the old file after the replacement: %q, %v; want it as it was", got, err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "another token\n" {
		t.Errorf("the new file: %q, %v", got, err)
	}
}

// A replacement that fails leaves nothing of its own behind, and the files next
// to it alone.
func TestWrite_AFailureLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.json")
	if err := Write(path, []byte("the token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory in the way of the rename is what a failed replacement looks
	// like wherever the test runs, root or not.
	target := filepath.Join(dir, "taken")
	if err := os.MkdirAll(filepath.Join(target, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(target, []byte("new\n"), 0o600); err == nil {
		t.Fatal("replacing a non-empty directory: no error")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "the token\n" {
		t.Errorf("the file next to it: %q, %v", got, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Errorf("temporary files left behind after a failure: %v", left)
	}
	if err := Write(filepath.Join(dir, "no", "such", "dir", "f"), []byte("x"), 0o600); err == nil {
		t.Error("a directory that is not there: no error")
	}
}
