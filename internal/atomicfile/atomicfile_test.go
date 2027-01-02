package atomicfile

import (
	"errors"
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

// A file that is only renamed has its name on the disk before its data. Replace
// syncs the data while the old file is still the one under the name.
func TestReplace_SyncsTheFileBeforeItTakesTheName(t *testing.T) {
	dir := t.TempDir()
	path, tmp := filepath.Join(dir, "xray"), filepath.Join(dir, "xray.1.tmp")
	for name, data := range map[string]string{path: "old", tmp: "the new core"} {
		if err := os.WriteFile(name, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	orig := fsync
	defer func() { fsync = orig }()
	var synced []string
	fsync = func(f *os.File) error {
		data, _ := os.ReadFile(f.Name())
		under, _ := os.ReadFile(path)
		synced = append(synced, filepath.Base(f.Name())+" = "+string(data)+", the name holds "+string(under))
		return orig(f)
	}
	if err := Replace(tmp, path); err != nil {
		t.Fatal(err)
	}
	if want := "xray.1.tmp = the new core, the name holds old"; len(synced) != 1 || synced[0] != want {
		t.Errorf("synced %q, want [%q]", synced, want)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "the new core" {
		t.Errorf("content %q, %v, want the new file", got, err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("the temporary file is still there (stat: %v)", err)
	}
}

// What could not be synced is not known to be whole, and does not take the name.
func TestReplace_AFileThatCannotBeSyncedStaysOut(t *testing.T) {
	dir := t.TempDir()
	path, tmp := filepath.Join(dir, "xray"), filepath.Join(dir, "xray.1.tmp")
	for name, data := range map[string]string{path: "old", tmp: "the new core"} {
		if err := os.WriteFile(name, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	orig := fsync
	defer func() { fsync = orig }()
	fsync = func(*os.File) error { return errors.New("input/output error") }
	if err := Replace(tmp, path); err == nil {
		t.Error("no error for a file that could not be synced")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "old" {
		t.Errorf("content %q, %v, want the old file", got, err)
	}
}
