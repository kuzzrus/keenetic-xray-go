package diskspace

import (
	"os"
	"runtime"
	"syscall"
)

// syncfsNumber is syncfs(2), which package syscall does not name for amd64.
var syncfsNumber = map[string]uintptr{"amd64": 306, "arm64": 267, "mipsle": 4342}[runtime.GOARCH]

// syncFilesystem writes out the filesystem of path, and only that one: sync(2)
// would wait for every disk of the router, a slow or dying USB one included, and
// nothing can cut that short. Best effort.
func syncFilesystem(path string) {
	if syncfsNumber == 0 {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	_, _, _ = syscall.Syscall(syncfsNumber, f.Fd(), 0, 0)
}
