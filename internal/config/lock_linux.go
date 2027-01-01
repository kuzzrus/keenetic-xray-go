package config

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// lockFile takes the lock that Save holds while it looks at the config and
// replaces it: a file of its own next to the config, never removed, since the
// config itself is replaced by every save. Each call opens the file anew, so
// the lock is also between the goroutines of one process.
//
// A save must not become impossible because of the lock. Where the file
// system has no such locks, or the lock file cannot be made, there is none,
// and Save still compares and replaces in a moment.
func lockFile(path string) (unlock func(), err error) {
	unlock, err = lockPath(path)
	if err != nil && !errors.Is(err, errLockBusy) {
		return func() {}, nil
	}
	return unlock, err
}

// lockPath is lockFile for LockPath, which is asked for by a command that has
// nothing else to keep two of it apart: a lock file that cannot be made is an
// error there. (A file system without such locks is still not.)
func lockPath(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(lockWait); ; time.Sleep(lockPoll) {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return func() {}, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, errLockBusy
		}
	}
}

// fileID is which file info is about: a save replaces the config with a new
// file, and that shows here even where the clock is too coarse to.
func fileID(info os.FileInfo) (dev, ino uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}
