// Package diskspace resolves the real filesystem behind a path (Entware
// routinely symlinks /opt to a USB mount, not the tiny internal flash
// overlay) and reports its free space.
//
// The real implementation lives in diskspace_unix.go and uses statfs(2),
// so it builds on unix only. diskspace_other.go provides a stub for other
// platforms (a Windows dev machine): the daemon itself only ever runs on
// Linux routers, but keeping the package buildable everywhere lets
// `go build ./...`, `go vet`, and the editor tooling work off-target.
package diskspace

// syncFS is a variable for the test.
var syncFS = syncFilesystem

// Room is FreeBytes for deciding whether want bytes fit on path. When there seem
// to be fewer, it has the kernel write out what it still holds in memory and
// looks again: UBIFS, on a router's internal flash, counts unwritten data as if
// it did not compress, and right after an `opkg install` 8 MB free read as 2.6.
func Room(path string, want int64) (int64, error) {
	free, err := FreeBytes(path)
	if err != nil || free >= want {
		return free, err
	}
	syncFS(path)
	return FreeBytes(path)
}
