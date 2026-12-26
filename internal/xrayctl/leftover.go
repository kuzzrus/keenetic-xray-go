package xrayctl

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A daemon that dies without a chance to clean up -- kill -9, the OOM killer, a
// crash -- leaves everything it supervised running. The next daemon starts its
// own next to that, and nothing complains: xray-core and naive both listen with
// SO_REUSEPORT, so the kernel deals the connections out to the old and the new
// one alike. The old one keeps the config it was started with: after a change
// of the profile 28 of 60 connections still went to the server before
// (measured 2026-12-27). And it takes its 17-40 MB for good.
//
// They are ended by whoever comes next, not made to die with the daemon
// (Pdeathsig): until the watchdog has started a new one, which takes up to two
// minutes, the orphaned xray is what keeps the tunnel up.

// Leftover says how to recognise one kind of process that the daemon starts.
// Both have to match. By name alone it could be an xray that the owner of the
// router runs for something else.
type Leftover struct {
	Name   string   // for the log; never the command line, naive's has a password in it
	Binary string   // the file it executes
	Args   []string // its arguments, from the first one on; there may be more
}

// RunArgs are the arguments of an xray that runs on the config at path.
func RunArgs(path string) []string { return []string{"run", "-c", path} }

// leftoverGrace is how long a process has to go, after SIGTERM and once more
// after SIGKILL. A variable for the tests.
var leftoverGrace = killGracePeriod

// StopLeftovers ends the processes of these kinds that a daemon which is gone
// left behind, and returns when they are. The child of a daemon that is running
// is none of them. Off Linux there is no /proc, and nothing is found.
func StopLeftovers(kinds []Leftover, logf func(format string, a ...any)) {
	left := findLeftovers(kinds)
	for _, p := range left {
		logf("stopping %s (pid %d), left running by a daemon that is gone", p.name, p.pid)
		p.signal(syscall.SIGTERM)
	}
	left = stillRunning(left, leftoverGrace)
	for _, p := range left {
		p.signal(syscall.SIGKILL)
	}
	for _, p := range stillRunning(left, leftoverGrace) {
		logf("%s (pid %d) is still running after SIGKILL", p.name, p.pid)
	}
}

// leftProcess is one that was found. started tells it from a later process that
// got the same number.
type leftProcess struct {
	name    string
	pid     int
	started string
}

func findLeftovers(kinds []Leftover) []leftProcess {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	exes := make([]string, len(kinds))
	for i, k := range kinds {
		exes[i] = realPath(k.Binary)
	}
	var found []leftProcess
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		// First, so that what is read below cannot be about a later process.
		st, ok := readStat(pid)
		if !ok {
			continue
		}
		exe, err := os.Readlink("/proc/" + e.Name() + "/exe")
		if err != nil {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)") // an update has replaced the file
		if !slices.Contains(exes, exe) {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimSuffix(string(cmdline), "\x00"), "\x00")[1:]
		for i, k := range kinds {
			if exes[i] == exe && len(args) >= len(k.Args) && slices.Equal(args[:len(k.Args)], k.Args) && !hasDaemon(st) {
				found = append(found, leftProcess{name: k.Name, pid: pid, started: st.started})
				break
			}
		}
	}
	return found
}

// hasDaemon reports whether the parent of a process is a daemon that is running:
// this one, or another that sees to its own. An orphan has been given to init.
// Only the start of the name counts: the files of a release are called
// keenetic-xray-linux-<arch>, and one can be run as it is.
func hasDaemon(st procStat) bool {
	if st.parent == os.Getpid() {
		return true
	}
	parent, ok := readStat(st.parent)
	if !ok || !strings.HasPrefix(parent.name, "keenetic-xray") {
		return false
	}
	cmdline, _ := os.ReadFile("/proc/" + strconv.Itoa(st.parent) + "/cmdline")
	return strings.Contains(string(cmdline), "\x00daemon\x00")
}

func (p leftProcess) running() bool {
	st, ok := readStat(p.pid)
	return ok && st.started == p.started
}

func (p leftProcess) signal(sig os.Signal) {
	// The handle first, then the look at whose it is: where the kernel has
	// pidfds, the signal cannot reach anybody else after that.
	h, err := os.FindProcess(p.pid)
	if err != nil {
		return
	}
	defer h.Release()
	if p.running() {
		_ = h.Signal(sig)
	}
}

// stillRunning waits for the processes to go and returns those that have not
// after limit. They are not our children, so there is nothing to wait on.
func stillRunning(ps []leftProcess, limit time.Duration) []leftProcess {
	for deadline := time.Now().Add(limit); ; time.Sleep(50 * time.Millisecond) {
		ps = slices.DeleteFunc(ps, func(p leftProcess) bool { return !p.running() })
		if len(ps) == 0 || time.Now().After(deadline) {
			return ps
		}
	}
}

// procStat is what is needed of /proc/<pid>/stat.
type procStat struct {
	name    string
	parent  int
	started string // ticks since boot
}

// readStat returns false for a process that is not there or is a zombie, which
// is only waiting for its parent to take note of the end.
func readStat(pid int) (procStat, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return procStat{}, false
	}
	st, state := parseStat(string(b))
	return st, state != "" && state != "Z" && state != "X"
}

// parseStat takes a line of /proc/<pid>/stat apart. The second field is the name
// in brackets, and the name itself may have spaces and brackets in it.
func parseStat(line string) (st procStat, state string) {
	from, to := strings.IndexByte(line, '('), strings.LastIndexByte(line, ')')
	if from < 0 || to < from {
		return procStat{}, ""
	}
	f := strings.Fields(line[to+1:]) // from field 3 on
	if len(f) < 20 {
		return procStat{}, ""
	}
	parent, err := strconv.Atoi(f[1])
	if err != nil {
		return procStat{}, ""
	}
	return procStat{name: line[from+1 : to], parent: parent, started: f[19]}, f[0]
}

// realPath is path the way /proc/<pid>/exe shows it, without symlinks. The file
// itself may be gone.
func realPath(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		return filepath.Join(dir, filepath.Base(path))
	}
	return path
}
