//go:build linux

package failover

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// pidsOf lists the processes that were started as program.
func pidsOf(program string) []int {
	var pids []int
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.HasPrefix(string(b), program+"\x00") {
			pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(f)))
			pids = append(pids, pid)
		}
	}
	return pids
}

// TestDaemon_Run_AfterAKilledDaemon: kill -9, which is also what the OOM killer
// and a crash come to, left the xray and the naive of the daemon running next to
// those of the one that the watchdog started. Both listen with SO_REUSEPORT, so
// the old ones went on getting their share of the connections.
func TestDaemon_Run_AfterAKilledDaemon(t *testing.T) {
	dir := t.TempDir()
	paths := helperPaths(dir)
	for _, p := range []string{paths.XrayBinary, paths.NaiveBinary} {
		if out, err := exec.Command("sh", "-c", `ln "$0" "$1" 2>/dev/null || cp "$0" "$1"`, os.Args[0], p).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	t.Cleanup(func() {
		for _, pid := range append(pidsOf(paths.XrayBinary), pidsOf(paths.NaiveBinary)...) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})

	killed := exec.Command(os.Args[0])
	killed.Env = append(os.Environ(), "FAILOVER_TEST_HELPER=daemon", "FAILOVER_TEST_DIR="+dir)
	if err := killed.Start(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 15*time.Second, func() bool { return len(pidsOf(paths.XrayBinary)) == 1 && len(pidsOf(paths.NaiveBinary)) == 1 })
	xray, naive := pidsOf(paths.XrayBinary)[0], pidsOf(paths.NaiveBinary)[0]
	_ = killed.Process.Kill()
	_ = killed.Wait()

	// It can happen while a pretest or the quality sweep is on, too.
	cfg := naiveConfig()
	for _, cmdline := range [][]string{
		append([]string{paths.XrayBinary}, xrayctl.RunArgs(paths.PretestConfig)...),
		append([]string{paths.XrayBinary}, xrayctl.RunArgs(paths.SweepConfig)...),
		{paths.NaiveBinary, naiveListenArg(naivePretestPort(cfg))},
	} {
		cmd := exec.Command("sh", append([]string{"-c", `"$0" "$@" >/dev/null 2>&1 &`}, cmdline...)...)
		cmd.Env = append(os.Environ(), paths.Env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	waitUntil(t, 15*time.Second, func() bool { return len(pidsOf(paths.XrayBinary)) == 3 && len(pidsOf(paths.NaiveBinary)) == 2 })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- NewDaemon(paths, cfg).Run(ctx) }()

	deadline := time.Now().Add(15 * time.Second)
	for program, old := range map[string]int{paths.XrayBinary: xray, paths.NaiveBinary: naive} {
		for {
			pids := pidsOf(program)
			if len(pids) == 1 && pids[0] != old {
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("%s: running as %v, want one process, and not %d of the daemon that was killed", filepath.Base(program), pids, old)
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
