// Package atomicfile replaces a file in one step, so that what was in it
// survives a write that does not finish.
package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Write replaces path with data at mode perm the way config.Save replaces
// config.json: the data goes to a temporary file next to it, which is synced
// and then renamed over it. A power loss or a full disk half way through
// leaves the old file as it was -- os.WriteFile truncates it first, and what
// it held is gone.
func Write(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("creating a temporary file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful Rename

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", tmpName, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if err := fsync(tmp); err != nil {
		tmp.Close()
		return fmt.Errorf("fsync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", tmpName, err)
	}
	return rename(tmpName, path)
}

// Replace puts tmp, a file that was written next to path, in its place with the
// same promise as Write: after a power loss path holds what it held before or
// all of tmp. A file that is only renamed has its name on the disk before its
// data, and what the flash then holds under that name is empty or cut short --
// for a program, one that does not start.
func Replace(tmp, path string) error {
	// Read-only is enough to sync a file, and leaves no descriptor that could
	// write to a program which is about to be run. Windows syncs only what it
	// could write to.
	flag := os.O_RDONLY
	if runtime.GOOS == "windows" {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(tmp, flag, 0)
	if err != nil {
		return err
	}
	err = fsync(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("fsync %s: %w", tmp, err)
	}
	return rename(tmp, path)
}

// fsync is a variable for the tests.
var fsync = func(f *os.File) error { return f.Sync() }

func rename(tmpName, path string) error {
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	// The new name is an entry in the directory, and that is on the disk only
	// once the directory is synced. As far as it can be: not every system lets
	// a directory be opened for it, and the file is in place either way.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		dir.Close()
	}
	return nil
}
