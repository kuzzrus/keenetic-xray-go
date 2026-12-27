//go:build linux

package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// shellFuncs cuts the named top-level functions out of a shell script,
// so a test can run them without the script's own top-level code.
func shellFuncs(t *testing.T, src string, names ...string) string {
	t.Helper()
	var b strings.Builder
	for _, name := range names {
		re := regexp.MustCompile(`(?ms)^` + regexp.QuoteMeta(name) + `\(\) \{\n.*?^\}\n`)
		fn := re.FindString(src)
		if fn == "" {
			t.Fatalf("function %s() not found", name)
		}
		b.WriteString(fn)
	}
	return b.String()
}

// fakeCurl logs every call and succeeds only when its arguments contain
// $CURL_OK_WHEN; a failing call first prints half a body to stdout, the
// way a download cut off mid-way does.
const fakeCurl = `#!/bin/sh
echo "$*" >> "$CURL_LOG"
case "$*" in
  *"$CURL_OK_WHEN"*) ;;
  *) printf 'partial'; exit 7 ;;
esac
out=
while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
if [ -n "$out" ]; then echo body > "$out"; else echo body; fi
`

// TestInstallFetch_Ladder runs install.sh's own fetch(): as is, then
// `-4 --curves X25519`, then through the tunnel -- stopping at the first
// that works, and never letting a failed try's partial output through.
func TestInstallFetch_Ladder(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	funcs := shellFuncs(t, string(src), "fetch", "fetch_curl", "curl_once", "tunnel_proxy")

	cases := []struct {
		name    string
		okWhen  string
		proxy   string
		wantOK  bool
		wantTry int
	}{
		{"direct works", "-fsSL", "socks5h://127.0.0.1:1080", true, 1},
		{"small hello works", "--curves X25519", "socks5h://127.0.0.1:1080", true, 2},
		{"tunnel works", "--proxy socks5h://127.0.0.1:1080", "socks5h://127.0.0.1:1080", true, 3},
		{"no tunnel on a first install", "--proxy", "", false, 2},
		{"nothing works", "never", "socks5h://127.0.0.1:1080", false, 3},
	}
	for _, tc := range cases {
		for _, toFile := range []bool{true, false} {
			name := tc.name + "/stdout"
			if toFile {
				name = tc.name + "/file"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(fakeCurl), 0o755); err != nil {
					t.Fatal(err)
				}
				out := ""
				if toFile {
					out = filepath.Join(dir, "out")
				}
				log := filepath.Join(dir, "curl.log")
				sh := shell()
				script := "set -eu\n" + funcs + "fetch https://example.invalid/x \"$OUT\"\n"
				cmd := exec.Command(sh[0], append(sh[1:], "-c", script)...)
				cmd.Env = append(os.Environ(),
					"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"CURL_LOG="+log, "CURL_OK_WHEN="+tc.okWhen, "OUT="+out,
					"KEENETIC_XRAY_FETCH_PROXY="+tc.proxy)
				stdout, runErr := cmd.Output()
				if (runErr == nil) != tc.wantOK {
					t.Fatalf("fetch succeeded = %v, want %v (%v)", runErr == nil, tc.wantOK, runErr)
				}
				tries, _ := os.ReadFile(log)
				if n := strings.Count(string(tries), "\n"); n != tc.wantTry {
					t.Errorf("%d curl calls, want %d:\n%s", n, tc.wantTry, tries)
				}
				if !tc.wantOK {
					return
				}
				got := string(stdout)
				if toFile {
					b, _ := os.ReadFile(out)
					got = string(b)
				}
				if got != "body\n" {
					t.Errorf("fetched %q, want just the successful try's body", got)
				}
			})
		}
	}
}

// Once keenetic-xray is installed curl may be removed, for 3 MB of flash: an update
// then downloads with the program itself.
func TestInstallFetch_WithoutCurl(t *testing.T) {
	if os.Getenv("KX_TEST_SHELL") != "" {
		t.Skip("a busybox may take its own wget before the one on PATH")
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "keenetic-xray")
	funcs := strings.ReplaceAll(shellFuncs(t, string(src), "fetch"), "/opt/sbin/keenetic-xray", program)
	const asIs = "#!/bin/sh\n" + `[ "$1 $2 $3" = "internal fetch https://example.invalid/x" ] || exit 9
if [ "$4" = -o ]; then echo "from the program" > "$5"; else echo "from the program"; fi
`
	cases := map[string]struct{ program, want string }{
		"it downloads":                  {asIs, "from the program\n"},
		"too old to":                    {"#!/bin/sh\necho usage >&2; exit 1\n", "from wget\n"},
		"a first install, nothing here": {"", "from wget\n"},
	}
	// PATH holds nothing but this wget, so there is no curl
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	wget := "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -O ] && out=\"$2\"; shift; done\n" +
		"if [ -n \"${out:-}\" ]; then echo from wget > \"$out\"; else echo from wget; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "wget"), []byte(wget), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, tc := range cases {
		os.Remove(program)
		if tc.program != "" {
			if err := os.WriteFile(program, []byte(tc.program), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, out := range []string{"", filepath.Join(dir, "out")} {
			sh := shell()
			at, err := exec.LookPath(sh[0])
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(at, append(sh[1:], "-c", "set -eu\n"+funcs+"fetch https://example.invalid/x \"$OUT\"\n")...)
			cmd.Env = []string{"PATH=" + bin, "OUT=" + out}
			got, err := cmd.Output()
			if err != nil {
				t.Fatalf("%s, to %q: %v", name, out, err)
			}
			if out != "" {
				got, _ = os.ReadFile(out)
			}
			if string(got) != tc.want {
				t.Errorf("%s, to %q: %q, want %q", name, out, got, tc.want)
			}
		}
	}
}

// opkg removes the installed version before it unpacks the new one: an update that
// does not fit has to be refused before that.
func TestInstallFits(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		freeKB  int
		oldKB   int    // the installed program, 0 for none
		running string // what runs from it
		pkg     string // what the package is called after the architecture
		want    bool
	}{
		"in the place of the old one":           {600, 3000, "daemon", "", true},
		"nothing runs":                          {600, 3000, "", "", true},
		"not even there":                        {400, 3000, "daemon", "", false},
		"a menu is open and keeps its place":    {600, 3000, "daemon menu", "", false},
		"a menu is open, the daemon is down":    {600, 3000, "menu", "", false},
		"a menu is open, there is room for two": {4000, 3000, "daemon menu", "", true},
		"a first install":                       {100, 0, "", "", true},
		"plenty of flash":                       {50000, 3000, "daemon menu", "", true},
		"unpacked, for a packed one":            {1600, 3000, "daemon", "_unpacked", true},
		"the same with less room":               {1400, 3000, "daemon", "_unpacked", false},
		"unpacked, for an unpacked one":         {1200, 10200, "daemon", "_unpacked", true},
		"packed, for an unpacked one":           {200, 10200, "daemon", "", true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			program, ipk := filepath.Join(dir, "sbin", "keenetic-xray"), filepath.Join(dir, "new.ipk")
			_ = os.Mkdir(filepath.Join(dir, "sbin"), 0o755)
			for path, kb := range map[string]int{program: tc.oldKB, ipk: 3000} {
				if kb > 0 {
					if err := os.WriteFile(path, make([]byte, kb<<10), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			for i, command := range strings.Fields(tc.running) {
				proc := filepath.Join(dir, "proc", strconv.Itoa(i+1))
				if err := os.MkdirAll(proc, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(program, filepath.Join(proc, "exe")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(proc, "cmdline"), []byte(program+"\x00"+command+"\x00"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			fn := shellFuncs(t, string(src), "fits")
			fn = strings.NewReplacer("/opt/sbin/keenetic-xray", program, "/proc/", dir+"/proc/").Replace(fn)
			free := strconv.Itoa(tc.freeKB)
			sh := shell()
			script := "set -eu\nfree_kb() { echo " + free + "; }\n" + fn + "fits || exit 1\necho went on\n"
			cmd := exec.Command(sh[0], append(sh[1:], "-c", script)...)
			cmd.Env = append(os.Environ(), "OPT_FREE="+free, "TMP_DIR=/tmp", "TMP_IPK="+ipk,
				"ASSET_URL=https://example.invalid/keenetic-xray_1.0-1_mipsel-3.4"+tc.pkg+".ipk")
			var stderr strings.Builder
			cmd.Stderr = &stderr
			out, _ := cmd.Output()
			if got := string(out) == "went on\n"; got != tc.want || (stderr.Len() == 0) != tc.want {
				t.Errorf("went on = %v, want %v; stderr: %s", got, tc.want, stderr.String())
			}
		})
	}
}
