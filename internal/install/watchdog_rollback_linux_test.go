package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWatchdogScript_Verification(t *testing.T) {
	sum := sumOf("verified")
	for _, tc := range []struct {
		name, cache, download, hash string
		fetch, install              bool
	}{
		{"offline", "verified", "", sum, false, true},
		{"small flash", "", "verified", sum, true, true},
		{"stale cache", "old", "verified", sum, true, true},
		{"mismatch", "old", "corrupt", sum, true, false},
		{"offline without cache", "", "", sum, true, false},
		{"missing sum", "", "verified", "", false, false},
		{"short sum", "", "verified", "bad", false, false},
		{"non hex", "", "verified", strings.Repeat("g", 64), false, false},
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
			bin("df", "echo header; echo tmpfs 1 1 16384")
			bin("curl", `echo fetch >>"$DIR/calls"
while [ $# -gt 1 ] && [ "$1" != -o ]; do shift; done
[ -n "$DOWNLOAD" ] || exit 1
printf '%s' "$DOWNLOAD" >"$2"`)
			bin("wget", "exit 1")
			bin("opkg", `echo install >>"$DIR/calls"
cat "$4" >"$DIR/installed"`)
			if tc.cache != "" {
				putFile(t, filepath.Join(dir, "watchdog-rollback.ipk"), tc.cache)
			}
			putFile(t, filepath.Join(dir, "self-update.json"), `{"ipk_url":"https://github.com/kuzzrus/keenetic-xray-go/releases/download/v0.32.144/x.ipk","sha256":"`+tc.hash+`"}`)
			for range 2 {
				runScript(t, dir, script, []string{"DIR=" + dir, "DOWNLOAD=" + tc.download})
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			want := ""
			if tc.fetch {
				want += "fetch\n"
			}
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
