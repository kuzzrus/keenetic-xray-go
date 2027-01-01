package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

func configFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := Default().Save(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustLoad(t *testing.T, path string) *Config {
	t.Helper()
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func named(remark string) Profile {
	p := validProfile()
	p.Remark = remark
	return p
}

// IsFile is how a program that keeps its config between commands learns that
// the file has moved on; and a copy (Clone) is as much the file's as what it
// was copied from.
func TestIsFile(t *testing.T) {
	path := configFile(t)
	if Default().IsFile(path) {
		t.Error("a config that was never read from the file passes for it")
	}
	mine := mustLoad(t, path)
	if !mine.IsFile(path) || !mine.Clone().IsFile(path) {
		t.Fatal("a config just read, or a copy of one, is not taken for the file")
	}
	if mine.IsFile(filepath.Join(t.TempDir(), "config.json")) {
		t.Error("it passes for a file somewhere else")
	}

	theirs := mustLoad(t, path)
	theirs.Profiles = append(theirs.Profiles, named("added over SSH"))
	if err := theirs.Save(path); err != nil {
		t.Fatal(err)
	}
	if mine.IsFile(path) || !theirs.IsFile(path) {
		t.Errorf("after their save: mine %v, theirs %v; want false, true", mine.IsFile(path), theirs.IsFile(path))
	}
	// The copy of an old read is an old read: it does not go over their change.
	if err := mine.Clone().Save(path); !errors.Is(err, ErrChangedMeanwhile) {
		t.Errorf("a copy saved over their change: %v, want it refused", err)
	}
}

// The CLI, the bot's handler and the daemon's jobs each read the config,
// change their copy and save it whole. The later save used to undo the
// earlier one without a word: a profile added over SSH was gone after the
// next tap in the bot.
func TestSave_DoesNotUndoWhatAnotherCommandSaved(t *testing.T) {
	path := configFile(t)
	cli, bot := mustLoad(t, path), mustLoad(t, path)

	cli.Profiles = append(cli.Profiles, named("added over SSH"))
	if err := cli.Save(path); err != nil {
		t.Fatal(err)
	}

	bot.XrayAccessLog = true
	err := bot.Save(path)
	if !errors.Is(err, ErrChangedMeanwhile) {
		t.Fatalf("the second save: %v, want ErrChangedMeanwhile", err)
	}
	if got := mustLoad(t, path); len(got.Profiles) != 1 || got.XrayAccessLog {
		t.Errorf("the file after the refused save: %d profile(s), access log %v; want what the first command saved", len(got.Profiles), got.XrayAccessLog)
	}

	// Read again, the same change goes in next to the other one.
	bot = mustLoad(t, path)
	bot.XrayAccessLog = true
	if err := bot.Save(path); err != nil {
		t.Fatal(err)
	}
	if got := mustLoad(t, path); len(got.Profiles) != 1 || !got.XrayAccessLog {
		t.Errorf("both changes are not there: %d profile(s), access log %v", len(got.Profiles), got.XrayAccessLog)
	}
}

// One command saves its config as often as it likes.
func TestSave_AgainAndAgain(t *testing.T) {
	path := configFile(t)
	cfg := mustLoad(t, path)
	for i := 0; i < 3; i++ {
		cfg.Profiles = append(cfg.Profiles, named(strconv.Itoa(i)))
		if err := cfg.Save(path); err != nil {
			t.Fatalf("save #%d: %v", i+1, err)
		}
	}
	if got := mustLoad(t, path); len(got.Profiles) != 3 {
		t.Errorf("%d profiles, want 3", len(got.Profiles))
	}
}

// A config that was not read from the file is written over it as before: a
// fresh setup, a restored copy.
func TestSave_AConfigThatWasNotReadFromTheFile(t *testing.T) {
	path := configFile(t)
	other := mustLoad(t, path)
	other.XrayAccessLog = true
	if err := other.Save(path); err != nil {
		t.Fatal(err)
	}

	fresh := Default()
	fresh.Profiles = []Profile{named("from scratch")}
	if err := fresh.Save(path); err != nil {
		t.Fatalf("a new config over the file: %v", err)
	}
	// And one read from another file.
	elsewhere := filepath.Join(t.TempDir(), "copy.json")
	if err := fresh.Save(elsewhere); err != nil {
		t.Fatal(err)
	}
	copied := mustLoad(t, elsewhere)
	other = mustLoad(t, path)
	other.XrayAccessLog = false
	if err := other.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := copied.Save(path); err != nil {
		t.Errorf("a config read from another file: %v", err)
	}
}

// Where there was no file, one that has appeared since is somebody's as well.
func TestSave_AFileThatWasNotThere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	first, second := mustLoad(t, path), mustLoad(t, path)
	if err := first.Save(path); err != nil {
		t.Fatalf("the first save of a new config: %v", err)
	}
	if err := first.Save(path); err != nil {
		t.Fatalf("and the one after it: %v", err)
	}
	if err := second.Save(path); !errors.Is(err, ErrChangedMeanwhile) {
		t.Errorf("over a file that has appeared meanwhile: %v, want ErrChangedMeanwhile", err)
	}
}

// An editor writes into the file that is there, which a save never does.
func TestSave_AFileThatWasEditedByHand(t *testing.T) {
	path := configFile(t)
	cfg := mustLoad(t, path)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // a clock that is coarse still moves
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(path); !errors.Is(err, ErrChangedMeanwhile) {
		t.Errorf("over a file edited in place: %v, want ErrChangedMeanwhile", err)
	}
}

// Two configs read from one file that nobody touched are equal, and so are a
// config and what is read back from where it was saved.
func TestLoad_EqualConfigsStayEqual(t *testing.T) {
	path := configFile(t)
	a, b := mustLoad(t, path), mustLoad(t, path)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("two reads of one file differ:\n%+v\n%+v", a, b)
	}
	a.XrayAccessLog = true
	if err := a.Save(path); err != nil {
		t.Fatal(err)
	}
	if c := mustLoad(t, path); !reflect.DeepEqual(a, c) {
		t.Errorf("a saved config and what is read back differ:\n%+v\n%+v", a, c)
	}
}

// Many commands at once, each reading, changing and saving, and reading again
// when it is refused: every change is in the file at the end. Without the lock
// two saves could both find the file as they had left it.
func TestSave_NothingIsLostBetweenManyWriters(t *testing.T) {
	if runtime.GOOS == "windows" {
		// A file that is being read cannot be replaced there, nor one that is
		// being replaced opened: a dozen writers at once fail of that, which
		// is not what this is about. The router is Linux.
		t.Skip("Windows does not let a file be replaced while it is read")
	}
	path := configFile(t)
	const writers = 12
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for try := 0; try < 500; try++ {
				cfg, err := Load(path)
				if err != nil {
					t.Error(err)
					return
				}
				cfg.Profiles = append(cfg.Profiles, named("writer "+strconv.Itoa(i)))
				err = cfg.Save(path)
				if err == nil {
					return
				}
				if !errors.Is(err, ErrChangedMeanwhile) {
					t.Error(err)
					return
				}
			}
			t.Errorf("writer %d never got its turn", i)
		}(i)
	}
	wg.Wait()
	got := mustLoad(t, path)
	seen := map[string]bool{}
	for _, p := range got.Profiles {
		seen[p.Remark] = true
	}
	if len(got.Profiles) != writers || len(seen) != writers {
		t.Errorf("%d profiles of %d writers are in the file (%d distinct)", len(got.Profiles), writers, len(seen))
	}
}

// A file that is gone was not saved by anybody: there is nothing in it for a
// save to undo, and the copy in memory is the only one there is. A file that
// has appeared is another matter, see TestSave_AFileThatWasNotThere.
func TestSave_AFileThatWasRemoved(t *testing.T) {
	path := configFile(t)
	mine := mustLoad(t, path)
	mine.Profiles = append(mine.Profiles, named("held in memory"))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !mine.IsFile(path) {
		t.Error("with the file gone, what was read from it passes for changed by somebody")
	}
	if err := mine.Save(path); err != nil {
		t.Fatalf("a save with the file gone: %v", err)
	}
	if got := mustLoad(t, path); len(got.Profiles) != 1 || got.Profiles[0].Remark != "held in memory" {
		t.Errorf("the file that is back has %d profile(s), want the one that was held", len(got.Profiles))
	}
	if err := mine.Save(path); err != nil {
		t.Errorf("and the save after it: %v", err)
	}
}

// LockPath is all that keeps two of a command apart, so it says so where the
// lock file cannot be made. Save does not: it still has its look at the file.
func TestLockPath_SaysSoWhenThereIsNoLockToHave(t *testing.T) {
	path := configFile(t)
	unlock, err := LockPath(path + ".agent")
	if err != nil {
		t.Fatalf("LockPath: %v", err)
	}
	unlock()
	if runtime.GOOS != "linux" {
		return // the lock is a file on Linux alone
	}
	for _, name := range []string{path + ".agent.lock", path + ".lock"} {
		if err := os.RemoveAll(name); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(name, 0o755); err != nil { // no file can be made of this name
			t.Fatal(err)
		}
	}
	if _, err := LockPath(path + ".agent"); err == nil {
		t.Error("LockPath with a directory where its file goes: no error")
	}
	if err := mustLoad(t, path).Save(path); err != nil {
		t.Errorf("a save with a directory where its lock file goes: %v", err)
	}
}
