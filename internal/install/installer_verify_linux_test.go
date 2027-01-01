//go:build linux

package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// verifyBench is a router whose opkg and curl write down what they were asked
// for. The release it sees has one package, "the .ipk", and the checksums.txt
// that is given here ("" for a release without one).
func verifyBench(t *testing.T, checksums string) (dir, script string) {
	t.Helper()
	dir = t.TempDir()
	script = relocated(t, dir, "install.sh")
	putFile(t, filepath.Join(dir, "bin", "opkg"), `#!/bin/sh
case $1 in
print-architecture) echo "arch all 1"; echo "arch mipsel-3.4 200" ;;
install) { echo "installed $(cat "$2")"; env | grep '^KEENETIC_XRAY_' | sort; } > '`+dir+`/told' ;;
esac
`)
	release := `{"browser_download_url": "https://example.invalid/keenetic-xray_1.0_mipsel-3.4.ipk"}`
	if checksums != "" {
		release += `
{"browser_download_url": "https://example.invalid/checksums.txt"}`
		putFile(t, filepath.Join(dir, "checksums"), checksums)
	}
	putFile(t, filepath.Join(dir, "release"), release+"\n")
	// An older release, with a package of its own: what a tag asks for.
	putFile(t, filepath.Join(dir, "release-v0.9"), strings.ReplaceAll(release, "_1.0_", "_0.9_")+"\n")
	putFile(t, filepath.Join(dir, "bin", "curl"), `#!/bin/sh
out=/dev/stdout url=
while [ $# -gt 0 ]; do
	case $1 in -o) out=$2; shift ;; https://*) url=$1 ;; esac
	shift
done
echo "$url" >> '`+dir+`/asked'
case $url in
https://api.github.com/repos/kuzzrus/keenetic-xray-go/releases/latest) cat '`+dir+`/release' > "$out" ;;
https://api.github.com/repos/kuzzrus/keenetic-xray-go/releases/tags/v0.9) cat '`+dir+`/release-v0.9' > "$out" ;;
*_0.9_*.ipk) echo 'the .ipk of 0.9' > "$out" ;;
*.ipk) echo 'the .ipk' > "$out" ;;
*/checksums.txt) cat '`+dir+`/checksums' > "$out" ;;
*) exit 22 ;;
esac
`)
	return dir, script
}

const (
	ipkName = "keenetic-xray_1.0_mipsel-3.4.ipk"
	ipkBody = "the .ipk\n"
	// The package of the release before it.
	oldIPKName = "keenetic-xray_0.9_mipsel-3.4.ipk"
	oldIPKBody = "the .ipk of 0.9\n"
)

// installed reports whether opkg was given the package.
func installed(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "told"))
	return err == nil && strings.HasPrefix(string(data), "installed the .ipk")
}

// What is installed as root has been checked against the release's
// checksums.txt: opkg removes the version that is there before it unpacks the
// new one, and a package that was cut short on the way leaves neither. Where it
// cannot be checked it is not installed, unless a person has said --no-verify;
// a sum that is there and does not match is refused whatever was said.
func TestInstaller_ChecksThePackage(t *testing.T) {
	good := sumOf(ipkBody) + "  " + ipkName + "\n"
	bad := strings.Repeat("0", 64) + "  " + ipkName + "\n"
	other := sumOf(ipkBody) + "  some-other-package.ipk\n"
	for _, tc := range []struct {
		name      string
		checksums string
		env, args []string
		installs  bool
		says      string
	}{
		{"the sum matches", good, nil, nil, true, ""},
		{"the sum does not match", bad, nil, nil, false, "checksum mismatch"},
		{"does not match, --no-verify", bad, nil, []string{"--no-verify"}, false, "checksum mismatch"},
		{"no line for the package", other, nil, nil, false, "no checksum for " + ipkName},
		{"no line, --no-verify", other, nil, []string{"--no-verify"}, true, "installing unverified"},
		{"no line, KEENETIC_XRAY_NO_VERIFY", other, []string{"KEENETIC_XRAY_NO_VERIFY=1"}, nil, true, "installing unverified"},
		{"no line, KEENETIC_XRAY_NO_VERIFY=0", other, []string{"KEENETIC_XRAY_NO_VERIFY=0"}, nil, false, "no checksum for " + ipkName},
		{"a release without checksums.txt", "", nil, nil, false, "no checksum for " + ipkName},
		{"without one, --no-verify", "", nil, []string{"--no-verify"}, true, "installing unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, script := verifyBench(t, tc.checksums)
			out, code := runScript(t, dir, script, tc.env, tc.args...)
			if got := installed(dir); got != tc.installs || (code == 0) != tc.installs {
				t.Fatalf("installed: %v (exit %d), want %v\n%s", got, code, tc.installs, out)
			}
			if !strings.Contains(out, tc.says) {
				t.Errorf("want it to say %q:\n%s", tc.says, out)
			}
			// The daemon that opkg starts is the one that runs the next update:
			// it must not inherit that this install went unchecked.
			if told, _ := os.ReadFile(filepath.Join(dir, "told")); strings.Contains(string(told), "NO_VERIFY") {
				t.Errorf("the package's scripts inherit it:\n%s", told)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "keenetic-xray-install.*")); len(left) > 0 {
				t.Errorf("left behind: %q", left)
			}
		})
	}
}

// A router has a sha256sum, or an openssl, or -- on an update -- the program
// that is installed already. With none of them the package is not installed,
// and the message says what would help.
func TestInstaller_WhatCountsTheSum(t *testing.T) {
	if os.Getenv("KX_TEST_SHELL") != "" {
		t.Skip("a busybox has a sha256sum of its own, whatever PATH says")
	}
	// A PATH with what install.sh needs and nothing that counts a sha256.
	tools := []string{"sh", "awk", "sed", "grep", "head", "basename", "df", "wc", "rm", "cat", "tr", "sync", "env", "sort", "mktemp", "mkdir"}
	bare := func(t *testing.T, dir string) string {
		t.Helper()
		min := filepath.Join(dir, "min")
		if err := os.Mkdir(min, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, tool := range tools {
			p, err := exec.LookPath(tool)
			if err != nil {
				t.Skip("no " + tool + " here")
			}
			if err := os.Symlink(p, filepath.Join(min, tool)); err != nil {
				t.Fatal(err)
			}
		}
		return "PATH=" + filepath.Join(dir, "bin") + ":" + min
	}
	good := sumOf(ipkBody) + "  " + ipkName + "\n"
	// The stand-ins below count the sum of the file they are given, with the
	// sha256sum of this machine by its full path: a sum that they knew
	// beforehand would pass whatever file install.sh handed them.
	sumTool, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Skip("no sha256sum here")
	}

	t.Run("nothing", func(t *testing.T) {
		dir, script := verifyBench(t, good)
		out, code := runScript(t, dir, script, []string{bare(t, dir)})
		if code == 0 || installed(dir) || !strings.Contains(out, "coreutils-sha256sum") {
			t.Errorf("exit %d, installed %v; want a refusal that names coreutils-sha256sum:\n%s", code, installed(dir), out)
		}
	})
	t.Run("openssl", func(t *testing.T) {
		dir, script := verifyBench(t, good)
		putFile(t, filepath.Join(dir, "bin", "openssl"), "#!/bin/sh\ns=$("+sumTool+" \"$3\")\necho \"SHA2-256($3)= ${s%% *}\"\n")
		if out, code := runScript(t, dir, script, []string{bare(t, dir)}); code != 0 || !installed(dir) {
			t.Errorf("exit %d, installed %v:\n%s", code, installed(dir), out)
		}
	})
	t.Run("the installed program", func(t *testing.T) {
		dir, script := verifyBench(t, good)
		putFile(t, filepath.Join(dir, "sbin", "keenetic-xray"), "#!/bin/sh\n[ \"$1 $2\" = 'internal sha256' ] || exit 1\ns=$("+sumTool+" \"$3\")\necho \"${s%% *}\"\n")
		if out, code := runScript(t, dir, script, []string{bare(t, dir)}); code != 0 || !installed(dir) {
			t.Errorf("exit %d, installed %v:\n%s", code, installed(dir), out)
		}
	})
	t.Run("a program from before it could", func(t *testing.T) {
		dir, script := verifyBench(t, good)
		putFile(t, filepath.Join(dir, "sbin", "keenetic-xray"), "#!/bin/sh\necho 'usage: keenetic-xray internal {...}' >&2\nexit 1\n")
		if out, code := runScript(t, dir, script, []string{bare(t, dir)}); code == 0 || installed(dir) {
			t.Errorf("exit %d, installed %v; an old program cannot count, so nothing is installed:\n%s", code, installed(dir), out)
		}
	})
}

// An update that the agent starts names the release whose install.sh it runs,
// so that the script and the package are of one version. Only a version tag
// is taken, and the daemon that opkg starts does not inherit it.
func TestInstaller_TheReleaseItIsTold(t *testing.T) {
	good := sumOf(ipkBody) + "  " + ipkName + "\n" + sumOf(oldIPKBody) + "  " + oldIPKName + "\n"
	asked := func(dir string) string {
		data, _ := os.ReadFile(filepath.Join(dir, "asked"))
		return string(data)
	}

	// The release it is told is not the latest one here, and has another
	// package: what opkg gets is that one.
	dir, script := verifyBench(t, good)
	out, code := runScript(t, dir, script, []string{"KEENETIC_XRAY_RELEASE_TAG=v0.9"})
	if told, _ := os.ReadFile(filepath.Join(dir, "told")); code != 0 || !strings.HasPrefix(string(told), "installed "+oldIPKBody) {
		t.Fatalf("exit %d, opkg was given %q, want the package of v0.9:\n%s", code, told, out)
	}
	if got := asked(dir); !strings.Contains(got, "/releases/tags/v0.9\n") || strings.Contains(got, "/releases/latest") || !strings.Contains(got, oldIPKName) {
		t.Errorf("asked for:\n%s\nwant the release v0.9 and its package, and not the latest", got)
	}
	if told, _ := os.ReadFile(filepath.Join(dir, "told")); strings.Contains(string(told), "RELEASE_TAG") {
		t.Errorf("the package's scripts inherit the tag:\n%s", told)
	}

	dir, script = verifyBench(t, good)
	if out, code := runScript(t, dir, script, nil); code != 0 || !installed(dir) || !strings.Contains(asked(dir), "/releases/latest\n") {
		t.Errorf("without a tag: exit %d, the latest installed: %v, asked for:\n%s\n%s", code, installed(dir), asked(dir), out)
	}

	for _, tag := range []string{"main", "v1.0;reboot", "1.0", "v1.0/../../main", "v1.0 x"} {
		dir, script := verifyBench(t, good)
		out, code := runScript(t, dir, script, []string{"KEENETIC_XRAY_RELEASE_TAG=" + tag})
		if code == 0 || installed(dir) || asked(dir) != "" {
			t.Errorf("tag %q: exit %d, installed %v, asked for %q; want it refused before anything is fetched\n%s", tag, code, installed(dir), asked(dir), out)
		}
	}
}

// The package is downloaded into a directory whose name can be worked out ahead
// of time, in a place that others may write to. A name that is taken is not
// this run's to empty: it is left with what is in it, and the next name is
// tried.
func TestInstaller_ADownloadDirectoryThatIsTakenIsLeftAlone(t *testing.T) {
	dir, script := verifyBench(t, sumOf(ipkBody)+"  "+ipkName+"\n")
	mkdir, err := exec.LookPath("mkdir")
	if err != nil {
		t.Skip("no mkdir on PATH")
	}
	// The first name turns out to be taken, by a directory with a file in it.
	putFile(t, filepath.Join(dir, "bin", "mkdir"), `#!/bin/sh
case $1 in
*/keenetic-xray-install.*.0) `+mkdir+` "$1" && echo theirs > "$1/file"; exit 1 ;;
esac
exec `+mkdir+` "$@"
`)
	out, code := runScript(t, dir, script, nil)
	if code != 0 || !installed(dir) {
		t.Fatalf("exit %d, installed %v: want the package installed from another directory\n%s", code, installed(dir), out)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "keenetic-xray-install.*"))
	if len(left) != 1 || !strings.HasSuffix(left[0], ".0") {
		t.Fatalf("directories left: %q, want the one that was taken and no other\n%s", left, out)
	}
	if data, err := os.ReadFile(filepath.Join(left[0], "file")); err != nil || string(data) != "theirs\n" {
		t.Errorf("what was in the taken directory: %q, %v; want it as it was", data, err)
	}
}
