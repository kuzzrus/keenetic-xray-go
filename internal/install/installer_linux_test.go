//go:build linux

package install

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These run the real install.sh and packaging/ipk/postinst from top to bottom,
// with /opt and /dev/tty moved into a temp directory and stand-ins for the
// programs they call.

// relocated is a script of this repository with its absolute paths moved into
// dir. It returns the path of the copy.
func relocated(t *testing.T, dir string, script ...string) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, script...)...))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.NewReplacer("/opt", dir, "/dev/tty", dir+"/tty").Replace(string(src))
	path := filepath.Join(dir, filepath.Base(script[len(script)-1]))
	putFile(t, path, text)
	return path
}

func putFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

// runScript runs path under the test shell with nothing of this process's
// environment but PATH, dir/bin in front of it.
func runScript(t *testing.T, dir, path string, env []string, args ...string) (out string, code int) {
	t.Helper()
	sh := shell()
	cmd := exec.Command(sh[0], append(append(slices.Clone(sh[1:]), path), args...)...)
	cmd.Env = append([]string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH")}, env...)
	data, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(data), cmd.ProcessState.ExitCode()
}

// sumOf is the sha256 of text, as checksums.txt has it.
func sumOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestInstaller_TunnelProxy(t *testing.T) {
	dir := t.TempDir()
	script := relocated(t, dir, "install.sh")
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(data), "tunnel_proxy() {")
	if !ok {
		t.Fatal("missing tunnel_proxy")
	}
	body, _, ok = strings.Cut(body, "\n}")
	if !ok {
		t.Fatal("unterminated function")
	}
	putFile(t, script, "tunnel_proxy() {"+body+"\n}\ntunnel_proxy\n")
	for config, want := range map[string]string{
		`{"socks_port": 2080, "http_port": 2081}`:                         "socks5h://127.0.0.1:2080",
		`{"socks_port": 2080, "http_port": 2081, "socks_disabled": true}`: "http://127.0.0.1:2081",
		`{"socks_disabled":true,"http_disabled":true,"http_port":2081}`:   "",
	} {
		putFile(t, filepath.Join(dir, "etc/keenetic-xray/config.json"), config)
		if out, code := runScript(t, dir, script, nil); code != 0 || strings.TrimSpace(out) != want {
			t.Errorf("%s: exit %d %q, want %q", config, code, out, want)
		}
	}
}

// What the package's scripts get to see of install.sh's flags, and of what it
// inherits: a daemon that an install started hands on the flags of that install
// when the bot's update button runs this script from inside it.
func TestInstaller_WhatThePackageIsTold(t *testing.T) {
	inherited := []string{
		"KEENETIC_XRAY_POSTINST=1",
		"KEENETIC_XRAY_SETUP_FROM=https://provider.example/first",
		"KEENETIC_XRAY_NO_PROXY0=1",
		"KEENETIC_XRAY_VARIANT=mini",
		"KEENETIC_XRAY_CORE=vendored",
		"KEENETIC_XRAY_CORE_TAG=v26.10.31",
		"KEENETIC_XRAY_CORE_FLAVOR=lite",
		"KEENETIC_XRAY_FETCH_PROXY=socks5h://127.0.0.1:1080",
	}
	const proxy = "KEENETIC_XRAY_FETCH_PROXY=socks5h://127.0.0.1:1080"
	for _, tc := range []struct {
		name string
		env  []string
		args []string
		want []string
	}{
		{"nothing", nil, nil, nil},
		{"--superlite", nil, []string{"--superlite"}, []string{"KEENETIC_XRAY_CORE_FLAVOR=superlite"}},
		{"--lite and an old core", nil, []string{"--lite", "--xray-core-tag=v26.11.9"},
			[]string{"KEENETIC_XRAY_CORE_FLAVOR=lite", "KEENETIC_XRAY_CORE_TAG=v26.11.9"}},
		{"a link", nil, []string{"--sub=https://provider.example/a?b=c", "--no-proxy0"},
			[]string{"KEENETIC_XRAY_NO_PROXY0=1", "KEENETIC_XRAY_SETUP_FROM=https://provider.example/a?b=c"}},
		{"an update from the bot", inherited, nil, []string{proxy}},
		{"an update from the bot with a flag of its own", inherited, []string{"--full"}, []string{proxy, "KEENETIC_XRAY_VARIANT=full"}},
		{"set by hand", []string{"KEENETIC_XRAY_CORE_TAG=v26.11.9"}, nil, []string{"KEENETIC_XRAY_CORE_TAG=v26.11.9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			script := relocated(t, dir, "install.sh")
			putFile(t, filepath.Join(dir, "bin", "opkg"), `#!/bin/sh
case $1 in
print-architecture) echo "arch all 1"; echo "arch mipsel-3.4 200" ;;
install) echo "package: $(cat "$2")"; { echo "installed"; env | grep '^KEENETIC_XRAY_' | sort; } > '`+dir+`/told' ;;
esac
`)
			putFile(t, filepath.Join(dir, "bin", "curl"), `#!/bin/sh
out= url=
while [ $# -gt 0 ]; do
	case $1 in -o) out=$2; shift ;; https://*) url=$1 ;; esac
	shift
done
case $url in
*/releases/latest) body='{"browser_download_url": "https://example.invalid/keenetic-xray_1.0_mipsel-3.4.ipk"}
{"browser_download_url": "https://example.invalid/checksums.txt"}' ;;
*.ipk) body='the .ipk' ;;
*/checksums.txt) body='`+sumOf("the .ipk\n")+`  keenetic-xray_1.0_mipsel-3.4.ipk' ;;
*) exit 22 ;;
esac
if [ -n "$out" ]; then echo "$body" > "$out"; else echo "$body"; fi
`)
			out, code := runScript(t, dir, script, tc.env, tc.args...)
			if code != 0 || !strings.Contains(out, "package: the .ipk") {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			if got := readLines(t, filepath.Join(dir, "told"))[1:]; !slices.Equal(got, tc.want) {
				t.Errorf("the package is told %q, want %q\n%s", got, tc.want, out)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "keenetic-xray-install.*")); len(left) > 0 {
				t.Errorf("left behind: %q", left)
			}
		})
	}
}

func TestInstaller_ReclaimsOnlyCandidate(t *testing.T) {
	dir := t.TempDir()
	script := relocated(t, dir, "install.sh")
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(data), "fits() {")
	if !ok {
		t.Fatal("missing fits")
	}
	body, _, ok = strings.Cut(body, "\n}")
	if !ok {
		t.Fatal("missing end of fits")
	}
	next, cache := filepath.Join(dir, "watchdog-next.ipk"), filepath.Join(dir, "watchdog-rollback.ipk")
	putFile(t, next, "candidate")
	putFile(t, cache, "working")
	putFile(t, filepath.Join(dir, "sbin", "keenetic-xray"), "program")
	putFile(t, script, `set -eu
cache_dir="$DIR"
TMP_IPK="$DIR/package.ipk"
TMP_DIR=/tmp
OPT_FREE=1
ASSET_URL=package.ipk
free_kb() { if [ -f "$DIR/watchdog-next.ipk" ]; then echo 1; else echo 1024; fi; }
fits() {`+body+"\n}\nfits\n")
	putFile(t, filepath.Join(dir, "package.ipk"), "new")
	out, code := runScript(t, dir, script, []string{"DIR=" + dir})
	if _, err := os.Stat(next); !os.IsNotExist(err) || code != 0 {
		t.Fatalf("candidate: %v, exit %d: %s", err, code, out)
	}
	if got, _ := os.ReadFile(cache); string(got) != "working" {
		t.Fatal("discarded rollback package")
	}
}

// A router with 128 MB of RAM gets the program unpacked, where its flash has room.
func TestInstaller_WhichPackage(t *testing.T) {
	if os.Getenv("KX_TEST_SHELL") != "" {
		t.Skip("a busybox may take its own df before the one on PATH")
	}
	const viva, giga = 120548, 250880 // MemTotal of a router with 128 MB, and of one with 256
	for _, tc := range []struct {
		name      string
		memKB     int
		fs        string
		freeKB    int
		installed bool
		published bool // whether the release has such a package
		unpacked  bool
	}{
		{"a first install", viva, "ubifs", 14000, false, true, true},
		{"no room for a core after it", viva, "ubifs", 13000, false, true, false},
		{"an update", viva, "ubifs", 3500, true, true, true},
		{"no room for the update", viva, "ubifs", 3000, true, true, false},
		{"a disk", viva, "ext4", 2000000, false, true, true},
		{"a small one", viva, "ext4", 30000, false, true, false},
		{"what it is on is unknown", viva, "", 30000, false, true, false},
		{"256 MB of RAM", giga, "ubifs", 60000, false, true, false},
		{"RAM unknown", 0, "ubifs", 60000, false, true, false},
		{"none published", viva, "ubifs", 60000, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			script := relocated(t, dir, "install.sh")
			text, err := os.ReadFile(script)
			if err != nil {
				t.Fatal(err)
			}
			putFile(t, script, strings.NewReplacer("/proc/meminfo", dir+"/meminfo", "/proc/mounts", dir+"/mounts").Replace(string(text)))
			if tc.memKB > 0 {
				putFile(t, filepath.Join(dir, "meminfo"), "MemTotal:       "+strconv.Itoa(tc.memKB)+" kB\nMemFree:        1 kB\n")
			}
			mounts := "/dev/root / squashfs ro 0 0\n"
			if tc.fs != "" {
				mounts += "/dev/ubi0_0 " + dir + " " + tc.fs + " rw,relatime 0 0\n"
			}
			putFile(t, filepath.Join(dir, "mounts"), mounts)
			if tc.installed {
				putFile(t, filepath.Join(dir, "sbin", "keenetic-xray"), "#!/bin/sh\nexit 1\n")
			}
			putFile(t, filepath.Join(dir, "bin", "df"), "#!/bin/sh\necho Filesystem 1K-blocks Used Available Use% Mounted on\necho /dev/ubi0_0 1 1 "+strconv.Itoa(tc.freeKB)+" 1% /\n")
			putFile(t, filepath.Join(dir, "bin", "opkg"), `#!/bin/sh
case $1 in
print-architecture) echo "arch mipsel-3.4 200" ;;
install) cp "$2" '`+dir+`/given' ;;
esac
`)
			assets := []string{"checksums.txt", "keenetic-xray_1.0-1_aarch64-3.10.ipk", "keenetic-xray_1.0-1_mipsel-3.4.ipk"}
			if tc.published {
				assets = append(assets, "keenetic-xray_1.0-1_mipsel-3.4_unpacked.ipk")
			}
			release := ""
			for _, a := range assets {
				release += `"browser_download_url": "https://example.invalid/v1.0/` + a + "\"\n"
			}
			putFile(t, filepath.Join(dir, "release"), release)
			putFile(t, filepath.Join(dir, "bin", "curl"), `#!/bin/sh
out=/dev/stdout url=
while [ $# -gt 0 ]; do
	case $1 in -o) out=$2; shift ;; https://*) url=$1 ;; esac
	shift
done
case $url in
*/releases/latest) cat '`+dir+`/release' > "$out" ;;
*.ipk) printf %s "${url##*/}" > "$out" ;; # a package holds its own name here
*/checksums.txt) for f in `+strings.Join(assets[1:], " ")+`; do echo "$(printf %s "$f" | sha256sum | cut -d' ' -f1)  $f"; done > "$out" ;;
*) exit 22 ;;
esac
`)
			out, code := runScript(t, dir, script, nil)
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			want := "keenetic-xray_1.0-1_mipsel-3.4.ipk"
			if tc.unpacked {
				want = "keenetic-xray_1.0-1_mipsel-3.4_unpacked.ipk"
			}
			if got := readLines(t, filepath.Join(dir, "given")); got[0] != want {
				t.Errorf("opkg is given %q, want %s\n%s", got, want, out)
			}
			cache, err := os.ReadFile(filepath.Join(dir, "var/log/keenetic-xray/watchdog-next.ipk"))
			if tc.freeKB >= 40960 {
				if err != nil || string(cache) != want {
					t.Errorf("verified candidate = %q, %v", cache, err)
				}
			} else if !os.IsNotExist(err) {
				t.Error("kept an extra IPK on tight storage")
			}
		})
	}
}

// postinstBench is a router on which the package has just been unpacked. Its
// keenetic-xray and init script write down how they were called and fail when
// $FAILS names them; `setup` also reads a line from the terminal and, unless told
// $NO_CORE, installs a core like the real wizard. With $CRASH the program does not
// even start.
func postinstBench(t *testing.T) (dir, script string) {
	t.Helper()
	dir = t.TempDir()
	putFile(t, filepath.Join(dir, "sbin", "keenetic-xray"), `#!/bin/sh
echo "$*" >> '`+dir+`/calls'
eval "$CRASH"
case "$*" in
"internal needs-setup") [ -n "$NEEDS_SETUP" ]; exit ;;
"setup --yes"*) [ "$KEENETIC_XRAY_POSTINST" = 1 ] || echo "no marker" >> '`+dir+`/calls' ;;
setup*)
	read -r typed
	echo "typed: $typed" >> '`+dir+`/calls'
	[ "$KEENETIC_XRAY_POSTINST" = 1 ] || echo "no marker" >> '`+dir+`/calls'
	[ -n "$NO_CORE" ] || { echo '#!/bin/sh' > '`+dir+`/sbin/xray'; chmod +x '`+dir+`/sbin/xray'; }
	;;
esac
case " $FAILS " in *" $1 "*) exit 1 ;; esac
exit 0
`)
	putFile(t, filepath.Join(dir, "etc", "init.d", "S99keenetic-xray"), `#!/bin/sh
echo "S99 $*" >> '`+dir+`/calls'
case " $FAILS " in *" S99 "*) exit 1 ;; esac
exit 0
`)
	return dir, relocated(t, dir, "packaging", "ipk", "postinst")
}

const askNeeds, fetchCore, fetchNaive, unattended = "internal needs-setup", "internal ensure-xray-core", "internal ensure-naive-core --timeout=2m", "internal postinst-setup"

// The order of the steps, for every way a router can get its configuration: the
// core is fetched after a setup, which decides which one it has to be, and the
// daemon comes last.
func TestPostinst_TheOrderOfTheSteps(t *testing.T) {
	const link = "KEENETIC_XRAY_SETUP_FROM=https://provider.example/a b"
	for _, tc := range []struct {
		name  string
		tty   bool
		naive bool
		env   []string
		want  []string
	}{
		{"an update", true, false, nil, []string{askNeeds, fetchCore, unattended, "S99 start"}},
		{"an update of a router with naive", false, true, nil, []string{askNeeds, fetchCore, fetchNaive, unattended, "S99 start"}},
		{"a link", true, false, []string{link},
			[]string{askNeeds, unattended, "setup --yes --proxy0 --from https://provider.example/a b", fetchCore, "S99 restart"}},
		{"a link, Proxy0 left alone", false, false, []string{link, "KEENETIC_XRAY_NO_PROXY0=1"},
			[]string{askNeeds, unattended, "setup --yes --no-proxy0 --from https://provider.example/a b", fetchCore, "S99 restart"}},
		{"the wizard", true, false, []string{"NEEDS_SETUP=1"},
			[]string{askNeeds, unattended, "setup", "typed: vless://x", "S99 restart"}},
		{"the wizard, Proxy0 left alone", true, false, []string{"NEEDS_SETUP=1", "KEENETIC_XRAY_NO_PROXY0=1"},
			[]string{askNeeds, unattended, "setup --no-proxy0", "typed: vless://x", "S99 restart"}},
		{"the wizard cut short", true, false, []string{"NEEDS_SETUP=1", "NO_CORE=1", "FAILS=setup"},
			[]string{askNeeds, unattended, "setup", "typed: vless://x", fetchCore, "S99 restart"}},
		{"the wizard cut short with some core in place", true, false, []string{"NEEDS_SETUP=1", "FAILS=setup"},
			[]string{askNeeds, unattended, "setup", "typed: vless://x", fetchCore, "S99 restart"}},
		{"the wizard ends without a core", true, false, []string{"NEEDS_SETUP=1", "NO_CORE=1"},
			[]string{askNeeds, unattended, "setup", "typed: vless://x", fetchCore, "S99 restart"}},
		{"nobody to ask", false, false, []string{"NEEDS_SETUP=1"}, []string{askNeeds, fetchCore, unattended, "S99 start"}},
		{"everything fails", false, true, []string{link, "FAILS=internal setup S99"},
			[]string{askNeeds, fetchNaive, unattended, "setup --yes --proxy0 --from https://provider.example/a b", fetchCore, "S99 restart"}},
		{"the program does not run", true, true, []string{link, "CRASH=kill -SEGV $$"}, []string{askNeeds, "S99 start"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, script := postinstBench(t)
			if tc.tty {
				putFile(t, filepath.Join(dir, "tty"), "vless://x\n")
			}
			if tc.naive {
				putFile(t, filepath.Join(dir, "sbin", "naive"), "")
			}
			out, code := runScript(t, dir, script, tc.env)
			if code != 0 {
				t.Errorf("exit %d: opkg would call the package broken", code)
			}
			if got := readLines(t, filepath.Join(dir, "calls")); !slices.Equal(got, tc.want) {
				t.Errorf("steps = %q\nwant    %q\n%s", got, tc.want, out)
			}
		})
	}
}

// A program that the kernel kills used to pass for one that found its config.
func TestPostinst_SaysThatTheProgramDoesNotRun(t *testing.T) {
	for _, tc := range []struct {
		crash, code string
		memory      bool // whether that is what it is put down to
	}{
		{"kill -SEGV $$", "139", true},
		{"kill -KILL $$", "137", true},
		{"exit 127", "127", false},
	} {
		dir, script := postinstBench(t)
		out, code := runScript(t, dir, script, []string{"NEEDS_SETUP=1", "CRASH=" + tc.crash})
		if code != 0 || !strings.Contains(out, "не запускается (код "+tc.code+")") || strings.Contains(out, "existing config found") {
			t.Errorf("%s: exit %d, says:\n%s", tc.crash, code, out)
		}
		if got := strings.Contains(out, "не хватает оперативной памяти: свободно "); got != tc.memory {
			t.Errorf("%s: put down to memory: %v, want %v\n%s", tc.crash, got, tc.memory, out)
		}
	}
}
