//go:build linux

package selfupdate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeOpkg puts an `opkg` stand-in first on PATH for the test.
func fakeOpkg(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "opkg"), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func rollbackFixture(t *testing.T) (marker, logPath string, opts RollbackOptions) {
	t.Helper()
	dir := t.TempDir()
	marker = filepath.Join(dir, "self-update.json")
	writeMarkerT(t, marker, Marker{PrevVersion: "0.32.81", IPKURL: "https://host/x.ipk", Arch: "aarch64-3.10", StartedAt: time.Now(), SHA256: sumOf([]byte("ipk"))})
	logPath = filepath.Join(dir, "log", "rollback.log")
	return marker, logPath, RollbackOptions{
		DownloadPath: filepath.Join(dir, "rb.ipk"),
		OpkgLog:      logPath,
		Program:      filepath.Join(dir, "keenetic-xray"),
		OpkgDir:      filepath.Join(dir, "opkg"),
		Fetch:        func(_ context.Context, _, dest string) error { return writeRaw(dest, "ipk") },
	}
}

// TestRollback_OpkgOutputGoesToAFile is N2 (2026-09-27 external review):
// opkg's output used to be a pipe into the process running the rollback.
// The package's prerm stopped the daemon with `killall keenetic-xray`,
// which killed that process too -- and opkg's next write died of SIGPIPE,
// leaving the package half-installed. With the output in a file there is
// no reader to lose.
func TestRollback_OpkgOutputGoesToAFile(t *testing.T) {
	fakeOpkg(t, `i=0; while [ $i -lt 50 ]; do echo "postinst step $i"; i=$((i+1)); done`+"\n")
	marker, logPath, opts := rollbackFixture(t)
	if err := Rollback(context.Background(), marker, opts); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	b, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(b), "postinst step 49") {
		t.Errorf("opkg's output did not all reach %s: %v\n%s", logPath, err, b)
	}
	if _, err := os.Stat(opts.DownloadPath); !os.IsNotExist(err) {
		t.Error("the downloaded .ipk was left behind")
	}
}

func TestRollback_OpkgFailureCarriesItsOwnWords(t *testing.T) {
	fakeOpkg(t, "echo 'Collected errors:'; echo ' * pkg_hash_check_unresolved: cannot find dependency'; exit 255\n")
	marker, _, opts := rollbackFixture(t)
	err := Rollback(context.Background(), marker, opts)
	if err == nil || !strings.Contains(err.Error(), "cannot find dependency") {
		t.Fatalf("err = %v, want opkg's own last lines in it", err)
	}
	if _, ok := ReadMarker(marker); !ok {
		t.Error("marker must survive a failed opkg install")
	}
}

// An opkg that runs out of space has removed the old package by then, the init
// script with it, unpacked a part of the program and emptied its own list of
// packages. All of it comes back.
func TestRollback_AFailedInstallIsUndone(t *testing.T) {
	const wipe = `rm -f "$D/keenetic-xray" "$D/init.d/S99" "$D"/opkg/info/keenetic-xray.*; rmdir "$D/init.d"; `
	cases := []struct {
		name, opkg string
		undone     bool // else there was nothing to undo but the list
	}{
		{"out of space", wipe + `printf '#!/bin/sh\nfals' > "$D/keenetic-xray"; : > "$D/opkg/status"; exit 255`, true},
		{"out of space after the program", wipe + `printf '#!/bin/sh\necho 0.32.128\n' > "$D/keenetic-xray"; chmod 755 "$D/keenetic-xray"; exit 255`, true},
		{"killed before it unpacked anything", wipe + `kill -9 $$`, true},
		{"refused at once", `exit 255`, false},
		{"only its list is lost", `: > "$D/opkg/status"; exit 255`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeOpkg(t, tc.opkg+"\n")
			marker, _, opts := rollbackFixture(t)
			dir := filepath.Dir(opts.Program)
			t.Setenv("D", dir)
			var logged strings.Builder
			opts.Log = func(f string, a ...any) { fmt.Fprintf(&logged, f+"\n", a...) }
			initScript := filepath.Join(dir, "init.d", "S99")
			files := map[string]string{
				opts.Program:                          "#!/bin/sh\necho 0.32.130\n",
				initScript:                            "#!/bin/sh\necho start\n",
				filepath.Join(opts.OpkgDir, "status"): "Package: busybox\nPackage: keenetic-xray\n",
				filepath.Join(opts.OpkgDir, "info", "keenetic-xray.prerm"): "#!/bin/sh\nexit 0\n",
				filepath.Join(opts.OpkgDir, "info", "keenetic-xray.list"):  opts.Program + "\n" + initScript + "\t0755\n",
			}
			for p, body := range files {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := Rollback(context.Background(), marker, opts); err == nil {
				t.Fatal("a failed opkg install went unnoticed")
			}
			for p, body := range files {
				fi, err := os.Stat(p)
				if err != nil {
					t.Errorf("%s did not come back: %v", p, err)
				} else if b, _ := os.ReadFile(p); string(b) != body || fi.Mode().Perm() != 0o755 {
					t.Errorf("%s = %q, mode %v; want it as it was", p, b, fi.Mode())
				}
			}
			if strings.Contains(logged.String(), "вернул на место") != tc.undone {
				t.Errorf("undone = %v, want %v; log:\n%s", !tc.undone, tc.undone, logged.String())
			}
			if _, ok := ReadMarker(marker); !ok {
				t.Error("the marker must stay for another try")
			}
		})
	}
}

// Another opkg is at work and has removed the package already: it is not ours to
// put back into the middle of that.
func TestRollback_LeavesAnotherInstallAlone(t *testing.T) {
	fakeOpkg(t, `rm -f "$PROGRAM"
echo "Collected errors:"
echo " * opkg_conf_load: Could not lock /opt/tmp/opkg.lock: Resource temporarily unavailable."
exit 255
`)
	marker, _, opts := rollbackFixture(t)
	t.Setenv("PROGRAM", opts.Program)
	if err := os.WriteFile(opts.Program, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(context.Background(), marker, opts); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(opts.Program); !os.IsNotExist(err) {
		t.Error("wrote into another opkg's install")
	}
	if lockedOut(fmt.Errorf("exit status 255\nwarning: cron: [* opkg_conf_load: Could not lock /opt/tmp/opkg.lock]\n * No space left on device")) {
		t.Error("the postinst's own trouble with the lock was taken for ours")
	}
}
