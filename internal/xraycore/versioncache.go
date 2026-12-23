package xraycore

import (
	"os"
	"sync"
)

// versionCache holds the last answer of CachedVersion and the file it is about.
var versionCache struct {
	sync.Mutex
	path string
	info os.FileInfo // nil: nothing remembered yet
	line string
}

// CachedVersion is Version for a caller that keeps asking about a file that
// almost never changes: the bot's status goes out every 30 seconds and shows
// the core's version. The published cores are UPX-packed, so each
// `xray version` unpacks the whole program into memory to print one line --
// 1.5-2 s of CPU and ~36 MB on a router, 5 % of a core around the clock.
//
// The binary is run once and then only when the file at that path is another
// one (replaced, rewritten, touched). A failure is not remembered, so a core
// that could not start for lack of memory is asked again next time. A caller
// that wants to know whether the core still *runs* needs Version.
func CachedVersion(binary string) (string, error) {
	return cachedVersion(binary, Version)
}

func cachedVersion(binary string, read func(string) (string, error)) (string, error) {
	// Before the run: a file swapped in the meantime then differs from what is
	// remembered, and the next call looks again.
	info, err := os.Stat(binary)
	if err != nil {
		return "", err
	}
	c := &versionCache
	c.Lock()
	defer c.Unlock()
	if c.info != nil && c.path == binary && sameFile(c.info, info) {
		return c.line, nil
	}
	line, err := read(binary)
	if err != nil {
		return "", err
	}
	c.path, c.info, c.line = binary, info, line
	return line, nil
}

// sameFile reports whether b is the file a was, unmodified.
func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
