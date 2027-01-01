//go:build linux

package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// standInDaemon starts a process that writes down every SIGUSR1 it gets, under
// the name and with the arguments given, and a pidfile that points at it, the
// way the daemon writes its own: the number, and when the process started. It
// returns the file the signals are noted in and the pidfile.
//
// The stand-in waits in `wait`, which a signal ends at once. Waiting in a
// `sleep` of its own, the shell ran the trap when that was over, up to a
// second later: longer than a test waits to say that no signal came, so such
// a test passed whatever the hook did.
func standInDaemon(t *testing.T, dir, name string, args ...string) (got, pidFile string) {
	t.Helper()
	got = filepath.Join(dir, "usr1")
	ready := filepath.Join(dir, "ready")
	prog := filepath.Join(dir, name)
	putFile(t, prog, "#!/bin/sh\ntrap 'echo usr1 >> \""+got+"\"' USR1\n: > \""+ready+"\"\nwhile :; do sleep 1 & wait $!; done\n")
	daemon := exec.Command(prog, args...)
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Process.Kill(); _ = daemon.Wait() })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(ready); err == nil {
			break // the trap is installed
		}
		if time.Now().After(deadline) {
			t.Fatal("the stand-in never got as far as its trap")
		}
	}
	pidFile = filepath.Join(dir, "keenetic-xray.pid")
	pid := daemon.Process.Pid
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(pid)+"\n"+startedAt(t, pid)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return got, pidFile
}

// startedAt is when pid started, as /proc has it and the daemon's pidfile
// carries it: field 22 of /proc/<pid>/stat.
func startedAt(t *testing.T, pid int) string {
	t.Helper()
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(stat[strings.LastIndex(string(stat), ") ")+2:]))
	if len(fields) < 20 {
		t.Fatalf("unexpected /proc/%d/stat: %s", pid, stat)
	}
	return fields[19]
}

// signalled waits for the stand-in to have noted a signal, or for long enough
// to say that none came.
func signalled(got string, want bool) bool {
	deadline := time.Now().Add(10 * time.Second)
	if !want {
		deadline = time.Now().Add(700 * time.Millisecond)
	}
	for {
		_, err := os.Stat(got)
		if err == nil || time.Now().After(deadline) {
			return err == nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The pidfile outlives a daemon that was killed, and its number goes to
// whatever starts next. SIGUSR1 ends a process that does not expect it, so the
// hooks signal the daemon and nobody else: not another program, and not
// another command of this one.
func TestNdmHooks_SignalNobodyButTheDaemon(t *testing.T) {
	hooks := map[string][]string{
		"netfilter.d":      {"type=iptables", "table=nat"},
		"ifipchanged.d":    nil,
		"ifstatechanged.d": {"up=up"},
	}
	for dirName, env := range hooks {
		hook, err := filepath.Abs(filepath.Join("..", "..", "packaging", "ndm", dirName, "50-keenetic-xray.sh"))
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, prog string
			args       []string
			token      string // what the pidfile says of the start, "" for what is true
			want       bool
		}{
			{"the daemon", "keenetic-xray", []string{"daemon"}, "", true},
			{"the daemon of a version that noted no start", "keenetic-xray", []string{"daemon"}, "none", true},
			{"a later daemon with the number of the one in the file", "keenetic-xray", []string{"daemon"}, "1", false},
			{"another command of ours", "keenetic-xray", []string{"status"}, "", false},
			{"another program", "ndmq", []string{"daemon"}, "", false},
		} {
			t.Run(dirName+"/"+tc.name, func(t *testing.T) {
				got, pidFile := standInDaemon(t, t.TempDir(), tc.prog, tc.args...)
				if tc.token != "" {
					number, _, _ := strings.Cut(string(mustRead(t, pidFile)), "\n")
					content := number + "\n"
					if tc.token != "none" {
						content += tc.token + "\n"
					}
					if err := os.WriteFile(pidFile, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				sh := shell()
				cmd := exec.Command(sh[0], append(sh[1:], hook)...)
				cmd.Env = append(append(os.Environ(), env...), "KEENETIC_XRAY_PID_FILE="+pidFile)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("hook: %v\n%s", err, out)
				}
				if s := signalled(got, tc.want); s != tc.want {
					t.Errorf("signalled = %v, want %v", s, tc.want)
				}
			})
		}
		t.Run(dirName+"/a pidfile that is not a number", func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "keenetic-xray.pid")
			if err := os.WriteFile(pidFile, []byte("-1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			sh := shell()
			cmd := exec.Command(sh[0], append(sh[1:], hook)...)
			cmd.Env = append(append(os.Environ(), env...), "KEENETIC_XRAY_PID_FILE="+pidFile)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("hook: %v\n%s", err, out)
			}
		})
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestNetfilterHook_SignalsOnOurTables runs the real
// packaging/ndm/netfilter.d hook the way ndm does -- $type and $table in
// the environment -- against a stand-in daemon that records SIGUSR1. nat
// is where adaptive routing's REDIRECT lives; the hook used to skip it,
// so a nat rebuild (a DHCP renew, a policy edit) left that traffic going
// direct until the daemon's 2-minute poll.
func TestNetfilterHook_SignalsOnOurTables(t *testing.T) {
	hook, err := filepath.Abs(filepath.Join("..", "..", "packaging", "ndm", "netfilter.d", "50-keenetic-xray.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		typ, table string
		signalled  bool
	}{
		{"iptables", "nat", true},
		{"iptables", "mangle", true},
		{"iptables", "filter", true},
		{"iptables", "raw", false},
		{"ip6tables", "nat", false}, // our rules are IPv4 only
	}
	for _, tc := range cases {
		t.Run(tc.typ+"/"+tc.table, func(t *testing.T) {
			dir := t.TempDir()
			got, pidFile := standInDaemon(t, dir, "keenetic-xray", "daemon")

			sh := shell()
			cmd := exec.Command(sh[0], append(sh[1:], hook)...)
			cmd.Env = append(os.Environ(), "type="+tc.typ, "table="+tc.table, "KEENETIC_XRAY_PID_FILE="+pidFile)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("hook: %v\n%s", err, out)
			}

			deadline := time.Now().Add(3 * time.Second)
			for {
				_, statErr := os.Stat(got)
				signalled := statErr == nil
				if signalled == tc.signalled && (signalled || time.Now().After(deadline)) {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("daemon signalled = %v, want %v", signalled, tc.signalled)
				}
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
}
