//go:build linux

package xrayctl

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// program puts the test binary at path, a program of its own to /proc/<pid>/exe.
func program(t *testing.T, path string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const put = `mkdir -p "$(dirname "$1")" && { ln "$0" "$1" 2>/dev/null || cp "$0" "$1"; }`
	if out, err := exec.Command("sh", "-c", put, self, path).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return path
}

// started waits for the stand-in that was told to write its number to pidFile.
func started(t *testing.T, pidFile string) int {
	t.Helper()
	var pid int
	waitUntil(t, 15*time.Second, func() bool {
		b, _ := os.ReadFile(pidFile)
		pid, _ = strconv.Atoi(string(b))
		return pid != 0
	})
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	return pid
}

func isRunning(pid int) bool {
	_, ok := readStat(pid)
	return ok
}

// orphan runs a stand-in whose parent, a shell, is gone at once.
func orphan(t *testing.T, behavior, program string, args ...string) int {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "pid")
	cmd := exec.Command("sh", append([]string{"-c", `"$0" "$@" >/dev/null 2>&1 &`, program}, args...)...)
	cmd.Env = append(append(os.Environ(), helperEnv(behavior)...), "XRAYCTL_TEST_PIDFILE="+pidFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("starting %s: %v: %s", program, err, out)
	}
	return started(t, pidFile)
}

func TestStopLeftovers(t *testing.T) {
	defer func(d time.Duration) { leftoverGrace = d }(leftoverGrace)
	leftoverGrace = 2 * time.Second

	dir := t.TempDir()
	production, pretest, own := filepath.Join(dir, "production.json"), filepath.Join(dir, "pretest.json"), filepath.Join(dir, "own.json")
	const listen, otherListen, proxy = "--listen=socks://127.0.0.1:11082", "--listen=socks://127.0.0.1:1081", "--proxy=https://alice:s3cret@h:443"
	xray, naive := program(t, filepath.Join(dir, "xray")), program(t, filepath.Join(dir, "naive"))
	kinds := []Leftover{
		{Name: "the production xray", Binary: xray, Args: RunArgs(production)},
		{Name: "the pretest xray", Binary: xray, Args: RunArgs(pretest)},
		{Name: "the production naive", Binary: naive, Args: []string{listen}},
		{Name: "nothing, there is no such file", Binary: filepath.Join(dir, "missing"), Args: RunArgs(production)},
	}

	leftovers := map[string]int{"an xray whose file an update has replaced": orphan(t, "wait", xray, RunArgs(production)...)}
	if err := os.Remove(xray); err != nil {
		t.Fatal(err)
	}
	program(t, xray)
	leftovers["an xray"] = orphan(t, "wait", xray, RunArgs(production)...)
	leftovers["an xray that does not listen to SIGTERM"] = orphan(t, "stubborn", xray, RunArgs(pretest)...)
	leftovers["a naive"] = orphan(t, "wait", naive, listen, proxy, "--log")

	others := map[string]int{
		"an xray of the owner":                 orphan(t, "wait", xray, RunArgs(own)...),
		"a check of our config":                orphan(t, "wait", xray, "run", "-test", "-c", production),
		"another program with the same words":  orphan(t, "wait", program(t, filepath.Join(dir, "own", "xray")), RunArgs(production)...),
		"a naive of the owner":                 orphan(t, "wait", naive, otherListen, proxy, "--log"),
		"a program that has our config as $1":  orphan(t, "wait", xray, production),
		"a program without a single argument":  orphan(t, "wait", xray),
		"a program that only mentions our own": orphan(t, "wait", naive, xray, "run", "-c", production),
	}

	// What this very process supervises.
	pidFile := filepath.Join(dir, "child.pid")
	sup := &Supervisor{BinaryPath: xray, ConfigPath: production, Env: append(helperEnv("wait"), "XRAYCTL_TEST_PIDFILE="+pidFile)}
	if err := sup.Start(); err != nil {
		t.Fatal(err)
	}
	defer sup.Stop()
	others["our own child"] = started(t, pidFile)

	// And what other daemons do. The kernel names a process after the file it was
	// started by, here a symlink.
	run := func(name string) (*exec.Cmd, int) {
		t.Helper()
		if err := os.Symlink(naive, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		pidFile := filepath.Join(dir, name+".pid")
		daemon := exec.Command(filepath.Join(dir, name), "daemon", xray, production)
		daemon.Env = append(append(os.Environ(), helperEnv("daemon")...), "XRAYCTL_TEST_PIDFILE="+pidFile)
		if err := daemon.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = daemon.Process.Kill(); _ = daemon.Wait() })
		return daemon, started(t, pidFile)
	}
	daemon, supervised := run("keenetic-xray")
	others["the child of a daemon that is running"] = supervised
	_, others["the child of a daemon run from the file of a release"] = run("keenetic-xray-linux-arm64")

	var log strings.Builder
	logf := func(format string, a ...any) { fmt.Fprintf(&log, format+"\n", a...) }
	StopLeftovers(kinds, logf)

	for what, pid := range leftovers {
		if isRunning(pid) {
			t.Errorf("%s (pid %d) is still running", what, pid)
		}
		if n := strings.Count(log.String(), fmt.Sprintf("(pid %d)", pid)); n != 1 {
			t.Errorf("%s (pid %d) is in the log %d times, want once", what, pid, n)
		}
	}
	for what, pid := range others {
		if !isRunning(pid) {
			t.Errorf("%s (pid %d) has been stopped", what, pid)
		}
	}
	if strings.Contains(log.String(), "s3cret") {
		t.Error("the password of naive is in the log")
	}
	if t.Failed() {
		t.Logf("log:\n%s", log.String())
	}

	// kill -9 of that daemon: its xray goes on, and now it is a leftover.
	_ = daemon.Process.Kill()
	_ = daemon.Wait()
	if !isRunning(supervised) {
		t.Fatal("the xray went down with its daemon, so there is nothing to test here")
	}
	StopLeftovers(kinds, logf)
	if isRunning(supervised) {
		t.Error("the xray of a daemon that was killed is still running")
	}
	if !isRunning(others["our own child"]) {
		t.Error("our own child has been stopped")
	}
}
