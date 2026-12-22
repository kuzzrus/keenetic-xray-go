package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	w := &Watcher{Path: path}
	get := func() *Config {
		t.Helper()
		c, err := w.Get()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	save := func(port int) {
		t.Helper()
		c := Default()
		c.Failover.SOCKSPort = port
		if err := c.Save(path); err != nil {
			t.Fatal(err)
		}
	}

	if got := get(); got.Failover.SOCKSPort != Default().Failover.SOCKSPort {
		t.Errorf("no file: port = %d, want the default", got.Failover.SOCKSPort)
	}

	save(21001)
	first := get()
	if first.Failover.SOCKSPort != 21001 {
		t.Fatalf("port = %d, want 21001: the file appeared", first.Failover.SOCKSPort)
	}
	if get() != first {
		t.Error("the file was read again although nothing changed")
	}

	// Same size, same time, a new file: what Save leaves within one tick of a
	// coarse clock.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	save(21002)
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := get(); got.Failover.SOCKSPort != 21002 {
		t.Errorf("port = %d, want 21002: Save replaced the file", got.Failover.SOCKSPort)
	}

	// An edit stat cannot see is picked up by age.
	w.at = time.Now().Add(-2 * watcherMaxAge)
	before := w.cfg
	if get() == before {
		t.Error("an old result was not re-read")
	}

	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if c, err := w.Get(); err == nil {
			t.Fatalf("a broken file gave %v", c)
		}
	}
	save(21003)
	if got := get(); got.Failover.SOCKSPort != 21003 {
		t.Errorf("port = %d, want 21003 once the file is good again", got.Failover.SOCKSPort)
	}
}
