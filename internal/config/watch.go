package config

import (
	"os"
	"time"
)

// watcherMaxAge bounds how long an edit that os.Stat cannot tell apart (an
// in-place write of the same size within the filesystem's mtime resolution)
// goes unnoticed.
const watcherMaxAge = 30 * time.Second

// Watcher hands out the config at Path and re-reads the file only when it has
// changed, for a loop that looks several times a second. The *Config is the
// same one until then: read it, never modify it. Not safe for concurrent use.
type Watcher struct {
	Path string

	cfg  *Config
	info os.FileInfo
	at   time.Time
}

// Get is Load(w.Path), or the previous result of it if the file is still the
// same. An error, or a file that does not exist, is never remembered.
func (w *Watcher) Get() (*Config, error) {
	// Stat first: a write between it and Load leaves an old info next to the
	// new contents, and the next Get reads once more. The other way round it
	// would miss the write.
	info, err := os.Stat(w.Path)
	if err != nil {
		w.cfg = nil
		return Load(w.Path)
	}
	if w.cfg != nil && time.Since(w.at) < watcherMaxAge && sameFile(w.info, info) {
		return w.cfg, nil
	}
	cfg, err := Load(w.Path)
	if err != nil {
		w.cfg = nil
		return nil, err
	}
	w.cfg, w.info, w.at = cfg, info, time.Now()
	return cfg, nil
}

// sameFile: Save replaces the file by rename, so its identity changes even
// when size and time do not.
func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
