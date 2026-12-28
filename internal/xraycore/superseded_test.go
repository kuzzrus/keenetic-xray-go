package xraycore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// A sum with a slip in it matches nothing, and nobody would notice.
func TestSupersededSums(t *testing.T) {
	for sum := range superseded {
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size || sum != strings.ToLower(sum) {
			t.Errorf("%q is no sha256 as fileSHA256 writes it", sum)
		}
	}
}

// The tag was published over: the core says of itself what the new one says, and
// only its sum tells that it is the old one.
func TestEnsure_ASupersededBuildIsReplaced(t *testing.T) {
	const old = "UPX! OLD"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(old)))
	superseded[sum] = true
	t.Cleanup(func() { delete(superseded, sum) })
	raw := programLike(900) // see TestEnsure_LowRAMOnATightFlash

	for _, tc := range []struct {
		name   string
		core   string // the one that runs there
		prefer string
		raw    string // what the release has unpacked, "" for nothing
		lowRAM bool
		flash  int64
		broken bool // the new core does not run
		src    string
		want   string // what is there afterwards
		asked  []string
	}{
		{"replaced", old, "", raw, false, 500 << 20, false, "vendored", packedCore, []string{""}},
		{"replaced on a tight flash", old, "", raw, false, 1 << 20, false, "vendored", packedCore, []string{""}},
		{"unpacked with little RAM", old, "", raw, true, 500 << 20, false, "vendored", raw, []string{".gz"}},
		{"no room for it unpacked", old, "", raw, true, 1 << 20, false, "vendored", packedCore, []string{".gz", ""}},
		{"no unpacked one published", old, "", "", true, 500 << 20, false, "vendored", packedCore, []string{""}},
		{"kept when the new one does not run", old, "", raw, false, 500 << 20, true, "existing", old, []string{""}},
		{"kept where opkg owns the core", old, "entware", raw, false, 500 << 20, false, "existing", old, nil},
		{"another build of the same version", "UPX! MINE", "", raw, false, 500 << 20, false, "existing", "UPX! MINE", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTightEnv(t, false)
			e.flash, e.lowRAM = tc.flash, tc.lowRAM
			if err := os.WriteFile(e.dest, []byte(tc.core), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.broken {
				e.smokeErr = func(p string) error {
					if p == e.dest {
						return nil
					}
					return errors.New("exit status 1")
				}
			}
			base, asked := bothForms(t, packedCore, tc.raw)
			opts := e.opts(base)
			opts.Prefer, opts.Force = tc.prefer, false
			opts.opkg = func(context.Context) error { t.Error("opkg was asked for its core"); return nil }
			opts.version = func(string) (string, error) {
				return strings.Replace(fullBanner, "26.11.9", strings.TrimPrefix(DefaultTag, "v"), 1), nil
			}

			src, err := Ensure(context.Background(), opts)
			if err != nil || src != tc.src || e.read() != tc.want || !slices.Equal(*asked, tc.asked) {
				t.Errorf("Ensure = (%q, %v) with %.20q in place and %q downloaded, want %q, %.20q and %q", src, err, e.read(), *asked, tc.src, tc.want, tc.asked)
			}
			e.noLeftovers()
		})
	}
}

// supersededCore puts a core at e.dest that the list knows, with opts to match.
func supersededCore(t *testing.T, e *tightEnv, base string) Options {
	t.Helper()
	const old = "UPX! OLD"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(old)))
	superseded[sum] = true
	t.Cleanup(func() { delete(superseded, sum) })
	if err := os.WriteFile(e.dest, []byte(old), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := e.opts(base)
	opts.Prefer, opts.Force = "", false
	opts.version = func(string) (string, error) { return "", errors.New("unreadable") }
	return opts
}

// On a tight flash the old core goes first. Without RAM for a copy of it a failed
// write leaves none, and that must not pass for the one that was there.
func TestEnsure_ASupersededCoreThatIsLostIsAnError(t *testing.T) {
	e := newTightEnv(t, false)
	base, _ := bothForms(t, packedCore, "")
	opts := supersededCore(t, e, base)
	e.ram = int64(len(packedCore)) + ramHeadroom // room to stage, none for a copy of the old
	e.smokeErr = func(p string) error {
		if p != e.dest && !strings.HasPrefix(p, e.stage) {
			return errors.New("exec format error")
		}
		return nil
	}
	src, err := Ensure(context.Background(), opts)
	if err == nil || src != "" || !strings.Contains(err.Error(), "old core was removed") {
		t.Errorf("Ensure = (%q, %v) with %q in place, want it to say that the core is gone", src, err, e.read())
	}
}

// The tunnel is down while the package is updated: a slow download is given up.
func TestEnsure_ASupersededCoreIsNotWaitedForLong(t *testing.T) {
	old := refreshLimit
	refreshLimit = 100 * time.Millisecond
	t.Cleanup(func() { refreshLimit = old })
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Second):
		}
	}))
	t.Cleanup(srv.Close)
	e := newTightEnv(t, false)
	e.flash = 500 << 20
	opts := supersededCore(t, e, srv.URL)

	start := time.Now()
	src, err := Ensure(context.Background(), opts)
	if err != nil || src != "existing" || e.read() != "UPX! OLD" || time.Since(start) > 10*time.Second {
		t.Errorf("Ensure = (%q, %v) after %v with %q in place, want the old core soon", src, err, time.Since(start), e.read())
	}
}

// The list is only good as long as nobody forgets it: this script stops a workflow
// from publishing over a build that is not in there.
func TestCheckSupersededScript(t *testing.T) {
	for _, name := range []string{"xray-core.yml", "xray-core-lite.yml"} {
		wf, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name))
		if err != nil || !strings.Contains(string(wf), "packaging/xray-core/check-superseded.sh \"") {
			t.Errorf("%s publishes cores without check-superseded.sh (%v)", name, err)
		}
	}
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}

	listed := ""
	for listed = range superseded {
		break
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const release = "xray-core/v26.12.22"
	for _, tc := range []struct {
		name, tag    string
		there, built string // the packed program: of the release, and of the workflow
		ok           bool
	}{
		{"nothing there yet", release, "", a, true},
		{"the same build once more", release, a, a, true},
		{"one that a router would keep", release, a, b, false},
		{"one that a router replaces", release, listed, b, true},
		{"one that it would replace for ever", release, listed, listed, false},
		{"nothing was built", release, a, "", false},
		{"for tests by hand", "xray-core-awg-dev/v26.12.22", a, b, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for sub, sum := range map[string]string{"there": tc.there, "built": tc.built} {
				if sum == "" {
					continue
				}
				file := filepath.Join(dir, sub, "xray-v26.12.22-linux-arm64.provenance.txt")
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				text := "size packed:     1\nsha256 unpacked: " + strings.Repeat("c", 64) + "\nsha256 packed:   " + sum + "\n"
				if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			gh := `#!/bin/sh
cd "$(dirname "$0")"
case $2 in
view) [ -d there ] || { echo "release not found" >&2; exit 1; }; ls there ;;
download) cp "there/$7" "$9" ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(gh), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", filepath.Join("..", "..", "packaging", "xray-core", "check-superseded.sh"), tc.tag, filepath.Join(dir, "built"))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=example/repo")
			if out, err := cmd.CombinedOutput(); (err == nil) != tc.ok {
				t.Errorf("%v, want it to pass: %v\n%s", err, tc.ok, out)
			}
		})
	}
}
