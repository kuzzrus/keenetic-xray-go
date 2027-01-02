//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestCmdDaemon_OnlyOne: a daemon started by hand while the service ran put its own
// xray next to the service's, and its end left two daemons behind.
func TestCmdDaemon_OnlyOne(t *testing.T) {
	dir := t.TempDir()
	// Should it get past the check: nothing to run on.
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(dir, "config.json"))
	t.Setenv("KEENETIC_XRAY_LOG_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "keenetic-xray")
	if err := os.Symlink(os.Args[0], name); err != nil {
		t.Fatal(err)
	}
	service := exec.Command(name, "daemon")
	service.Env = append(os.Environ(), "KEENETIC_TEST_FAKE_XRAY=wait")
	if err := service.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = service.Process.Kill(); _ = service.Wait() }()
	pid := service.Process.Pid
	pidFile := writePIDFileLines(t, strconv.Itoa(pid), procStartToken(pid))
	// Start returns once the child's exec has closed our end of a pipe, and
	// that is before the new program's name and command line are in place: for
	// that moment /proc shows a process with no `daemon` to it, and the second
	// daemon found nobody to give way to -- a few runs in a hundred on a busy
	// machine. A real daemon writes its pidfile itself, long after.
	for i := 0; otherDaemonPID() != pid; i++ {
		if i == 500 {
			t.Fatalf("the stand-in (pid %d) never showed as a daemon", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := cmdDaemon(nil); err == nil || !strings.Contains(err.Error(), "(pid "+strconv.Itoa(pid)+")") {
		t.Errorf("a second daemon: %v, want a refusal that names pid %d", err, pid)
	}
	if _, err := os.Stat(pidFile); err != nil {
		t.Errorf("the pidfile of the service: %v", err)
	}

	// Killed, but still there as a zombie until we wait for it.
	if err := service.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	for i := 0; otherDaemonPID() != 0; i++ {
		if i == 500 {
			t.Fatal("a daemon that was killed still keeps the next one from starting")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if processName(pid) != "keenetic-xray" {
		t.Error("the stand-in is gone altogether, so this was not about a zombie")
	}

	writePIDFileLines(t, strconv.Itoa(os.Getpid()))
	withProcessName(t, func(int) string { return "keenetic-xray" })
	if got := otherDaemonPID(); got != 0 {
		t.Errorf("a pidfile with our own number, from before a reboot: %d, want 0", got)
	}
}

// TestInternalStopLeftovers is what the init script's stop and kill rely on when
// the daemon is gone: whatever it had started goes, and a config.json that cannot
// be read is no reason for it to stay.
func TestInternalStopLeftovers(t *testing.T) {
	dir := t.TempDir()
	xray, naive := filepath.Join(dir, "xray"), filepath.Join(dir, "naive")
	for _, p := range []string{xray, naive} {
		if out, err := exec.Command("sh", "-c", `ln "$0" "$1" 2>/dev/null || cp "$0" "$1"`, os.Args[0], p).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	configs := map[string]string{}
	for _, name := range []string{"PRODUCTION", "PRETEST", "SWEEP"} {
		configs[name] = filepath.Join(dir, name+".json")
		t.Setenv("KEENETIC_XRAY_"+name+"_CONFIG", configs[name])
	}
	t.Setenv("KEENETIC_XRAY_BINARY", xray)
	t.Setenv("KEENETIC_XRAY_NAIVE_BINARY", naive)
	t.Setenv("KEENETIC_XRAY_CONFIG", filepath.Join(dir, "config.json"))
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEENETIC_TEST_FAKE_XRAY", "wait") // for the processes started from here on

	running := func() (pids []int) {
		files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, f := range files {
			if b, err := os.ReadFile(f); err == nil && strings.HasPrefix(string(b), dir) {
				pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(f)))
				pids = append(pids, pid)
			}
		}
		return pids
	}
	t.Cleanup(func() {
		for _, pid := range running() {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	for _, cmdline := range [][]string{
		{xray, "run", "-c", configs["PRODUCTION"]},
		{xray, "run", "-c", configs["PRETEST"]},
		{xray, "run", "-c", configs["SWEEP"]},
		{naive, "--listen=socks://127.0.0.1:11082", "--proxy=https://u:p@h:443", "--log"},
		{naive, "--listen=socks://127.0.0.1:11083", "--proxy=https://u:p@h:443", "--log"},
	} {
		if out, err := exec.Command("sh", append([]string{"-c", `"$0" "$@" >/dev/null 2>&1 &`}, cmdline...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	for i := 0; len(running()) != 5; i++ {
		if i == 500 {
			t.Fatalf("%d of the 5 stand-ins are running", len(running()))
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := run([]string{"internal", "stop-leftovers"}); err != nil {
		t.Fatal(err)
	}
	for _, pid := range running() {
		b, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		t.Errorf("still running: %s", strings.ReplaceAll(string(b), "\x00", " "))
	}
}
