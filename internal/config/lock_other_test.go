//go:build !linux

package config

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

// One file is one lock, however its path is spelled: config.json and
// ./config.json used to be two.
func TestLockFile_OneFileHoweverItsPathIsSpelled(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// In a bubble of its own, where "the other one is waiting by now" is
	// something to know (synctest.Wait) and not to give a while for.
	synctest.Test(t, func(t *testing.T) {
		unlock, err := lockFile("config.json")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan error, 1)
		go func() {
			again, err := lockFile(filepath.Join(dir, "config.json"))
			if err == nil {
				again()
			}
			got <- err
		}()
		synctest.Wait()
		select {
		case err := <-got:
			t.Fatalf("the same file under another spelling was locked twice at once (%v)", err)
		default:
		}
		unlock()
		synctest.Wait()
		select {
		case err := <-got:
			if err != nil {
				t.Errorf("the lock, once it was free: %v", err)
			}
		default:
			t.Error("the lock was not had after it was free")
		}
	})
	if _, err := os.Stat(filepath.Join(dir, "config.json.lock")); err == nil {
		t.Error("a lock file was made where the locks are of the process")
	}
}
