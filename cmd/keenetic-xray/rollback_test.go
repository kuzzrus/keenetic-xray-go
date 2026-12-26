package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// flashOf gives /opt and the RAM disk so much free space for the test.
func flashOf(t *testing.T, opt, ram int64) {
	t.Helper()
	orig, origExec, origPath := freeSpace, execProgram, ownPath
	t.Cleanup(func() { freeSpace, execProgram, ownPath = orig, origExec, origPath })
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("KEENETIC_XRAY_OPT", "/opt")
	freeSpace = func(path string) (int64, error) {
		if path == "/opt" {
			return opt, nil
		}
		return ram, nil
	}
}

func TestStepOffFlash(t *testing.T) {
	var ran []string
	run := func(result error) func(string, ...string) error {
		ran = nil
		return func(path string, args ...string) error {
			ran = append([]string{path}, args...)
			return result
		}
	}

	flashOf(t, 3<<20, 100<<20)
	execProgram = run(errors.New("noexec"))
	dir := stepOffFlash("internal", "self-rollback", "--watchdog")
	if dir == "" {
		t.Fatal("stayed on the flash")
	}
	defer os.RemoveAll(dir)
	copied := filepath.Join(dir, "keenetic-xray")
	if !slices.Equal(ran, []string{copied, "internal", "self-rollback", "--watchdog"}) {
		t.Errorf("ran %q", ran)
	}
	self, _ := os.Executable()
	want, _ := os.Stat(self)
	if got, err := os.Stat(copied); err != nil || got.Size() != want.Size() || runtime.GOOS != "windows" && got.Mode().Perm()&0o111 == 0 {
		t.Errorf("the copy: %v, %v; want all of %s, executable", got, err, self)
	}

	// the copy goes on from there, and does not make another one
	execProgram, ownPath = run(nil), func() (string, error) { return copied, nil }
	if got := stepOffFlash("internal", "self-rollback"); got != dir || ran != nil {
		t.Errorf("as the copy: %q, ran %q; want its own directory and no other start", got, ran)
	}
	ownPath = os.Executable

	for name, free := range map[string][2]int64{"enough flash": {200 << 20, 100 << 20}, "no RAM for it": {3 << 20, 8 << 20}} {
		flashOf(t, free[0], free[1])
		execProgram = run(nil)
		if got := stepOffFlash("internal", "self-rollback"); got != "" || ran != nil {
			t.Errorf("%s: %q, ran %q; want everything to stay as it is", name, got, ran)
		}
	}
}

// The rollback downloads for minutes on a slow line, and the watchdog looks every
// two: a second one would fight the first over the flash and over opkg.
func TestPlannedDowntime_ARollbackThatIsStillDownloading(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	if busy := plannedDowntime(); busy != "" {
		t.Skip("something of the kind is going on here:", busy)
	}
	// a shell that goes by the program's name, and takes "internal" for its script
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "internal"), []byte("sleep 30; :\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"self-rollback", "--watchdog"}, {"self-rollback"}, {"watchdog-restart-hook"}} {
		c := exec.Command("sh")
		c.Args, c.Dir = append([]string{"/opt/sbin/keenetic-xray", "internal"}, args...), dir
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		busy := plannedDowntime()
		err := rollbackAndStart(false)
		_ = c.Process.Kill()
		_ = c.Wait()
		if !strings.Contains(busy, "rollback") {
			t.Errorf("%q: plannedDowntime = %q", args, busy)
		}
		if err == nil || !strings.Contains(err.Error(), "не начат") {
			t.Errorf("%q: a second rollback next to it: %v, want it refused", args, err)
		}
	}
	if isRollback("timeout\x00300\x00keenetic-xray\x00internal\x00self-rollback\x00") {
		t.Error("what runs the rollback was taken for another one")
	}
}

func TestCmdFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/install.sh" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("echo hello\n"))
	}))
	defer srv.Close()
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(t.TempDir(), "none.json"))
	dest := filepath.Join(t.TempDir(), "x.sh")
	if err := cmdInternal([]string{"fetch", srv.URL + "/install.sh", "-o", dest}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "echo hello\n" {
		t.Errorf("downloaded %q", b)
	}
	out := captureStdout(t, func() {
		if err := cmdInternal([]string{"fetch", srv.URL + "/install.sh"}); err != nil {
			t.Error(err)
		}
	})
	if out != "echo hello\n" {
		t.Errorf("printed %q", out)
	}
	for _, args := range [][]string{{srv.URL + "/nothing", "-o", dest}, {}, {"-o", dest}, {"ftp://x/y"}, {srv.URL + "/install.sh", "more"}} {
		if err := cmdFetch(args); err == nil {
			t.Errorf("fetch %q: no error", args)
		}
	}
}
