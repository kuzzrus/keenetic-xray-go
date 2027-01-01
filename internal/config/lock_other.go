//go:build !linux

package config

import (
	"os"
	"sync"
	"time"
)

// Only Linux runs on the router. Elsewhere the saves of one process still take
// their turns, each path's among themselves.
var saveLocks sync.Map // path -> chan struct{}

func lockFile(path string) (unlock func(), err error) {
	held, _ := saveLocks.LoadOrStore(path, make(chan struct{}, 1))
	lock := held.(chan struct{})
	t := time.NewTimer(lockWait)
	defer t.Stop()
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-t.C:
		return nil, errLockBusy
	}
}

// fileID: the size and the time of the last write have to do here.
func fileID(os.FileInfo) (dev, ino uint64) { return 0, 0 }
