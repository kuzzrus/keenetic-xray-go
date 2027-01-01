//go:build !linux

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// One file is one lock, however its path is spelled: config.json and
// ./config.json used to be two.
func TestLockFile_OneFileHoweverItsPathIsSpelled(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	unlock, err := lockFile("config.json")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		again, err := lockFile(filepath.Join(dir, ".", "sub", "..", "config.json"))
		if err == nil {
			again()
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("the same file under another spelling was locked twice at once (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-got:
		if err != nil {
			t.Errorf("the lock, once it was free: %v", err)
		}
	case <-time.After(lockWait):
		t.Error("the lock was never had after it was free")
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json.lock")); err == nil {
		t.Error("a lock file was made where the locks are of the process")
	}
}
