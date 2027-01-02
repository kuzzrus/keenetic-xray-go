package xraycore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/meminfo"
)

// The normal install writes the new core next to the old one and renames it
// over (so a router is never without a working core), which needs room for
// both at once. A router with ~22 MB of flash has none: the agent and a core
// already take 14 of it. installTight is the other way: stage the download in
// RAM, verify and smoke-test it there, then remove the old core and write the
// new one into the space it frees -- keeping a copy of the old one in RAM, when
// there is room for one, to put back if the write fails.
//
// It cannot work on a core that is running: the process keeps the old file's
// space until it exits (and the file cannot be rewritten in place, ETXTBSY).
// That case is reported as a *FlashTightError with InUse set and the caller
// stops xray first -- which is what the package upgrade already does, its
// prerm stops the daemon before postinst installs the core.
//
// Nor does it help a core that is bigger than the old one and all the free space
// together: TooBig, and only a smaller build will do.
const (
	// assumedAssetBytes stands in for the download size when the server did
	// not send one: the biggest packed core we publish is ~10.7 MB.
	assumedAssetBytes = 12 << 20
	// flashHeadroom is what must stay free after the new core is written
	// next to the old one: UBIFS reports its free space optimistically.
	flashHeadroom = 2 << 20
	// lastHeadroom is what a core may squeeze that down to when there is no
	// smaller one to take instead: the config and the logs still have to be
	// written.
	lastHeadroom = 512 << 10
	// ramHeadroom is the same for the staging directory.
	ramHeadroom = 2 << 20
)

// FlashTightError says the new core cannot be put next to the old one, and why
// the tight-flash route could not be taken either. Ensure never falls back to
// opkg on it (opkg's core is bigger still).
type FlashTightError struct {
	Dir     string // the directory of the core
	Free    int64  // free bytes there
	Need    int64  // size of the new core
	RAMFree int64  // free bytes in the staging directory, -1 if unknown
	RAMFull bool   // the staging directory has no room for the download
	InUse   bool   // the old core is being executed, so its space cannot be freed
	// TooBig: not even in place of the old core. Free counts its space in then, and
	// Need what has to stay free.
	TooBig bool
}

func (e *FlashTightError) Error() string {
	if e.TooBig {
		return fmt.Sprintf("this core does not fit in %s: it needs %s with a little to spare, and no more than %s can be freed for it -- take a smaller one (--flavor=lite, --flavor=superlite) or make room", e.Dir, mib(e.Need), mib(e.Free))
	}
	have := fmt.Sprintf("not enough flash in %s for the old and the new core at once (%s free, ~%s needed)", e.Dir, mib(e.Free), mib(e.Need))
	switch {
	case e.RAMFull:
		return fmt.Sprintf("%s, and not enough room to stage the download in RAM (%s free): free some space or enlarge /tmp", have, mib(e.RAMFree))
	case e.InUse:
		return have + ", and xray is running from the old core, which keeps its space until it exits: stop the keenetic-xray service, run `keenetic-xray internal ensure-xray-core`, then start it again"
	}
	return have
}

func mib(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/(1<<20)) }

// assetSize is the size to plan for: what the server announced, else a
// stand-in.
func assetSize(contentLength int64) int64 {
	if contentLength > 0 {
		return contentLength
	}
	return assumedAssetBytes
}

// freeBytes is the free space around path, for something that takes want.
func freeBytes(opts Options, path string, want int64) (int64, error) {
	if opts.free != nil {
		return opts.free(path)
	}
	return diskspace.Room(path, want)
}

func coreInUse(opts Options, path string) bool {
	if opts.inUse != nil {
		return opts.inUse(path)
	}
	return executableInUse(path)
}

// executableInUse reports whether some process is executing the file at path,
// by looking at every /proc/<pid>/exe. Without /proc (a dev machine) nothing is
// found.
func executableInUse(path string) bool {
	want, err := filepath.EvalSymlinks(path)
	if err != nil {
		want = path
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if n := e.Name(); n == "" || n[0] < '0' || n[0] > '9' {
			continue
		}
		exe, err := os.Readlink("/proc/" + e.Name() + "/exe")
		if err != nil {
			continue
		}
		if strings.TrimSuffix(exe, " (deleted)") == want {
			return true
		}
	}
	return false
}

// installTight installs the already-opened download into the space the old
// core occupies. Everything that can fail without touching the old core is done
// first: whether it fits at all, the in-use check, the download and its checksum,
// and the smoke test in RAM. An unpacked core would take too much of that, so it is
// tried on flash only -- and never without a copy of the old one to go back to.
func installTight(ctx context.Context, opts Options, dest string, a *asset, need, free int64, smoke func(string) error) error {
	dir := filepath.Dir(dest)
	stageRoot := opts.StageDir
	if stageRoot == "" {
		stageRoot = os.TempDir()
	}

	size := assetSize(a.resp.ContentLength)
	ramFree, err := ramRoom(opts, stageRoot, size+ramHeadroom)
	if err != nil {
		ramFree = -1 // unknown: try, the write itself will say
	}
	old, haveOld := installedCore(dest)
	// The size first: nobody should stop xray for a core that cannot be kept. One
	// that the server did not announce is no reason to refuse.
	room, spare := free, int64(lastHeadroom)
	if a.unpacked { // there is a smaller one to go to, the packed
		spare = flashHeadroom
	}
	if haveOld { // one that already lives with less still gets its updates
		room, spare = free+old.flash, min(free, spare)
	}
	if len(opts.Smaller) > 0 {
		spare = flashHeadroom
	}
	if a.resp.ContentLength > 0 && room < need+spare {
		return &FlashTightError{Dir: dir, Free: room, Need: need + spare, RAMFree: ramFree, TooBig: true}
	}
	// Before downloading anything: a running core cannot be replaced this way.
	inUse := &FlashTightError{Dir: dir, Free: free, Need: need, RAMFree: ramFree, InUse: true}
	if haveOld && coreInUse(opts, dest) {
		return inUse
	}
	staging := size + ramHeadroom
	if a.unpacked {
		staging += old.ram
	}
	if ramFree >= 0 && ramFree < staging {
		return &FlashTightError{Dir: dir, Free: free, Need: need, RAMFree: ramFree, RAMFull: true}
	}
	stage, err := os.MkdirTemp(stageRoot, "keenetic-xray-core-")
	if err != nil {
		return fmt.Errorf("staging the download in %s: %w", stageRoot, err)
	}
	defer os.RemoveAll(stage)

	staged := filepath.Join(stage, "xray")
	if err := saveVerified(a, staged, false); err != nil {
		return err
	}
	if !a.unpacked {
		if err := os.Chmod(staged, 0o755); err != nil {
			return err
		}
		if err := checkCore(opts, a, staged, smoke, " from "+stageRoot+" (a binary this router cannot run, or a temp directory mounted noexec)"); err != nil {
			return err
		}
	}

	// A copy of the old core in RAM, if there is room for one beside the new.
	backup := ""
	if haveOld && (a.unpacked || ramFree < 0 || ramFree-size >= old.ram+ramHeadroom) {
		b := filepath.Join(stage, "xray.old")
		if err := old.copyTo(b); err == nil {
			backup = b
		} else if a.unpacked {
			return fmt.Errorf("keeping a copy of the old core in %s: %w", stageRoot, err)
		}
	}

	if haveOld {
		// An unpacked core is tried only once it is on flash, where the old one was.
		if a.unpacked && opts.BeforeRemoval != nil {
			if err := opts.BeforeRemoval(); err != nil {
				return fmt.Errorf("checking the installed core before removal: %w", err)
			}
		}
		// Out of time: the check of the new core would not really run, and with the
		// old one gone nothing would be left to tell. Keep the one that is there.
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("ran out of time before replacing the core, the installed one stays: %w", err)
		}
		// Once more, the download took its time: an xray started meanwhile keeps the
		// space of the old core, and then neither the new one could be written nor
		// the old one put back.
		if coreInUse(opts, dest) {
			return inUse
		}
		if err := os.Remove(dest); err != nil {
			return err // nothing lost yet
		}
		// UBIFS hands a deleted file's space back only once the journal is
		// committed; without this the write below can fail with "no space"
		// although the space is, on paper, free.
		syncDir(dir)
	}
	err = putFile(staged, a.unpacked, dest, func(p string) error {
		if a.unpacked {
			return checkCore(opts, a, p, smoke, "")
		}
		if err := smoke(p); err != nil {
			return fmt.Errorf("the core written to %s does not run: %w", dir, err)
		}
		return nil
	})
	if err == nil {
		return nil
	}
	switch {
	case backup != "":
		// What was written of the new core is deleted by now, and UBIFS gives that
		// space back only with the journal, as above: the old one needs it.
		syncDir(dir)
		if rerr := putFile(backup, !old.packed, dest, nil); rerr != nil {
			return fmt.Errorf("writing the new core failed (%v) and putting the old one back failed too: %w", err, rerr)
		}
		return fmt.Errorf("writing the new core failed, the old one was put back: %w", err)
	case haveOld:
		return fmt.Errorf("the old core was removed to make room and the new one could not be written (no RAM left to keep a copy of the old): %w -- run `keenetic-xray internal ensure-xray-core` again", err)
	}
	return err
}

// ramRoom is how much can be staged in dir, which on a router is in RAM: its tmpfs
// may be bigger than what is left of that.
func ramRoom(opts Options, dir string, want int64) (int64, error) {
	free, err := freeBytes(opts, dir, want)
	if _, avail, merr := meminfo.Read(); merr == nil && avail > 0 && (err != nil || avail < free) {
		return avail, nil
	}
	return free, err
}

// readBack is a variable for the tests, which have no broken flash.
var readBack = fileSHA256

// putFile copies the core src, gunzipping it if asked to, to dest through a temp
// file in dest's directory, reads back what the flash really holds, has check look
// at it and renames it into place.
func putFile(src string, gunzip bool, dest string, check func(string) error) error {
	tmpFile, err := os.CreateTemp(filepath.Dir(dest), filepath.Base(dest)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp) // a no-op once renamed

	in, err := os.Open(src)
	if err != nil {
		tmpFile.Close()
		return err
	}
	h := sha256.New()
	_, copyErr := copyCore(io.MultiWriter(tmpFile, h), in, gunzip)
	in.Close()
	if copyErr == nil {
		copyErr = tmpFile.Sync()
	}
	if closeErr := tmpFile.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return fmt.Errorf("writing %s: %w", tmp, copyErr)
	}
	got, err := readBack(tmp)
	if err != nil {
		return err
	}
	if want := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s reads back as %s, want %s (flash write error?)", tmp, got, want)
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if check != nil {
		if err := check(tmp); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	syncDir(filepath.Dir(dest)) // the new name has to survive a power cut too
	return nil
}

// syncDir flushes a directory's entries, best effort: it is a durability and
// space-reclamation nicety, and not every platform can fsync a directory.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
