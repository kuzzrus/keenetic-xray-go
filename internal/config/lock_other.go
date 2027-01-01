//go:build !linux

package config

import (
	"os"
	"time"
)

// Only Linux runs on the router. Elsewhere the saves of one process still take
// their turns.
var saveLock = make(chan struct{}, 1)

func lockFile(string) (unlock func(), err error) {
	t := time.NewTimer(lockWait)
	defer t.Stop()
	select {
	case saveLock <- struct{}{}:
		return func() { <-saveLock }, nil
	case <-t.C:
		return nil, errLockBusy
	}
}

// fileID: the size and the time of the last write have to do here.
func fileID(os.FileInfo) (dev, ino uint64) { return 0, 0 }
