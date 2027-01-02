package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/selfupdate"
)

func TestWatchdogScript_Verification(t *testing.T) {
	sum := sumOf("verified")
	for _, tc := range []struct {
		name, cache, download, hash string
		fetches                     int
		install                     bool
	}{
		{"offline", "verified", "", sum, 0, true},
		{"small flash", "", "verified", sum, 1, true},
		{"stale cache", "old", "verified", sum, 1, true},
		{"mismatch", "old", "corrupt", sum, 1, false},
		{"offline without cache", "", "", sum, 3, false},
		{"network recovers", "", "retry", sum, 2, true},
		{"missing sum", "", "verified", "", 0, false},
		{"short sum", "", "verified", "bad", 0, false},
		{"non hex", "", "verified", strings.Repeat("g", 64), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			script, log := filepath.Join(dir, "watchdog.sh"), filepath.Join(dir, "watchdog.log")
			if err := writeWatchdogScript(script, "false", log, "broken"); err != nil {
				t.Fatal(err)
			}
			bin := func(name, body string) { putFile(t, filepath.Join(dir, "bin", name), "#!/bin/sh\n"+body+"\n") }
			bin("broken", "exit 126")
			bin("ps", "exit 0")
			bin("mktemp", "exit 127")
			bin("sleep", "exit 0")
			bin("df", "echo header; echo tmpfs 1 1 16384")
			bin("curl", `echo fetch >>"$DIR/calls"
while [ $# -gt 1 ] && [ "$1" != -o ]; do shift; done
[ -n "$DOWNLOAD" ] || exit 1
if [ "$DOWNLOAD" = retry ]; then
    if [ ! -f "$DIR/tried" ]; then touch "$DIR/tried"; exit 1; fi
    DOWNLOAD=verified
fi
printf '%s' "$DOWNLOAD" >"$2"`)
			bin("wget", "exit 1")
			bin("opkg", `echo install >>"$DIR/calls"
cat "$4" >"$DIR/installed"`)
			if tc.cache != "" {
				putFile(t, filepath.Join(dir, "watchdog-rollback.ipk"), tc.cache)
			}
			putFile(t, filepath.Join(dir, "self-update.json"), `{"ipk_url":"`+selfupdate.IPKURL("0.32.144", "mipsel-3.4")+`","sha256":"`+tc.hash+`"}`)
			for range 2 {
				runScript(t, dir, script, []string{"DIR=" + dir, "DOWNLOAD=" + tc.download})
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			want := strings.Repeat("fetch\n", tc.fetches)
			if tc.install {
				want += "install\n"
			}
			body, _ := os.ReadFile(filepath.Join(dir, "installed"))
			report, _ := os.ReadFile(log)
			if string(calls) != want || (tc.install && string(body) != "verified") || (!tc.install && !strings.Contains(string(report), "rollback FAILED")) {
				t.Fatalf("calls=%q want %q, installed=%q, log=%s", calls, want, body, report)
			}
		})
	}
}

func TestWatchdogScript_NoVerifierKeepsMarker(t *testing.T) {
	dir := t.TempDir()
	script, log := filepath.Join(dir, "watchdog.sh"), filepath.Join(dir, "watchdog.log")
	if err := writeWatchdogScript(script, "false", log, "broken"); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	for name, body := range map[string]string{"broken": "exit 126", "ps": "exit 0", "grep": "exit 1", "date": "echo now", "curl": "echo download >>$LOG"} {
		putFile(t, filepath.Join(bin, name), "#!/bin/sh\n"+body+"\n")
	}
	marker := filepath.Join(dir, "self-update.json")
	putFile(t, marker, `{"sha256":"`+sumOf("test")+`"}`)
	out, code := runScript(t, dir, script, []string{"PATH=" + bin})
	report, _ := os.ReadFile(log)
	if _, err := os.Stat(marker); err != nil || code != 0 || !strings.Contains(string(report), "no SHA-256 tool") || strings.Contains(string(report), "rolling back to") {
		t.Fatalf("exit %d, marker %v, output=%s log=%s", code, err, out, report)
	}
}
