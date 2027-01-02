// Package naivecore ensures a runnable `naive` binary is present on the
// router -- the NaiveProxy client (github.com/klzgrad/naiveproxy) the
// failover package's sidecar manager supervises for Profile.Protocol ==
// "naive" (see docs/HANDOFF-naive.md). It mirrors internal/xraycore's
// download-verify-smoke shape, simplified: naive isn't in any Entware
// feed, so there's no opkg fallback. A working binary of another version
// than the pin is replaced, like xray-core's: naive carries Chromium's
// certificate handling, so an old one is a security problem and not just
// an old one.
//
// Unlike xray-core, this package never compiles anything: naive is a
// prebuilt Chromium-net binary klzgrad already publishes for our
// architectures (the static openwrt build, to stay clear of Entware's
// libc). .github/workflows/naive-core.yml re-hosts it under this repo's
// own releases (naive-core/<version>) with a provenance file, the same
// trust shape as xray-core/<tag>.
package naivecore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
	"github.com/kuzzrus/keenetic-xray-go/internal/netfetch"
)

// PinnedVersion is the klzgrad/naiveproxy release this project has
// mirrored and smoke-tested. Kept in sync with packaging/naive-core/version
// (enforced by a test, same as xraycore.DefaultTag <-> packaging/xray-core/version).
const PinnedVersion = "v154.0.8037.49-5"

const defaultBaseURL = "https://github.com/kuzzrus/keenetic-xray-go/releases/download/naive-core"

// maxAssetBytes caps the vendored-binary download. Unpacked naive is
// ~12-14 MB; the packed asset is smaller, but bound generously against a
// broken or hostile endpoint (same reasoning as xraycore.maxAssetBytes).
const maxAssetBytes = 40 << 20

// Options configures Ensure. The zero value is usable: it installs
// PinnedVersion to /opt/sbin/naive.
type Options struct {
	Dest    string // naive binary destination; "" -> /opt/sbin/naive
	Version string // "" -> PinnedVersion
	BaseURL string // "" -> defaultBaseURL
	HTTP    *http.Client

	// Force re-installs even when a runnable binary of the wanted version is
	// already at Dest.
	// Still safe: installVendored downloads to a temp file and
	// smoke-tests it there, only renaming over Dest once that passes, so
	// a broken download never replaces a working naive.
	Force bool

	// Test hooks; nil selects the real implementation.
	smoke   func(bin string) error           // "<bin> --version" must exit 0
	version func(bin string) (string, error) // "<bin> --version" first line; nil -> Version
}

// Ensure guarantees a runnable naive binary at opts.Dest and reports
// where it came from: "existing" or "vendored". A binary that runs but
// reports another version than the wanted one is replaced, so a pin bump
// reaches a router on its next call (postinst makes one on every agent
// update). A binary that runs is never lost: a replacement is only swapped
// in after it smoke-tests in a temp file, and a failed download returns an
// error with the old one still in place.
func Ensure(ctx context.Context, opts Options) (string, error) {
	dest := opts.Dest
	if dest == "" {
		dest = "/opt/sbin/naive"
	}
	smoke := opts.smoke
	if smoke == nil {
		smoke = func(bin string) error { return exec.Command(bin, "--version").Run() }
	}

	if !opts.Force && smoke(dest) == nil {
		vf := opts.version
		if vf == nil {
			vf = Version
		}
		want := opts.Version
		if want == "" {
			want = PinnedVersion
		}
		if line, err := vf(dest); err != nil || !Differs(line, want) {
			return "existing", nil
		}
	}
	if err := installVendored(ctx, opts, dest, smoke); err != nil {
		return "", err
	}
	return "vendored", nil
}

// Differs reports whether a `naive --version` line ("naive 154.0.8037.49")
// names definitely another version than tag ("v154.0.8037.49-5"). naive prints
// the Chromium version only, so two packagings of one Chromium (-4, -5) can't be
// told apart and count as the same, and a line in a shape we don't know counts
// as the same too: a reinstall is never gambled on a guess.
func Differs(line, tag string) bool {
	f := strings.Fields(line)
	if len(f) != 2 || f[0] != "naive" || strings.Count(f[1], ".") != 3 {
		return false
	}
	want, _, _ := strings.Cut(strings.TrimPrefix(tag, "v"), "-")
	return f[1] != want
}

// Version runs `<binary> --version` and returns its output, e.g.
// "naive 154.0.8037.49". Mirrors xraycore.Version so status/doctor code
// can report both cores the same way.
func Version(binary string) (string, error) {
	out, err := exec.Command(binary, "--version").Output()
	if err != nil {
		return "", err
	}
	first := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	if first == "" {
		return "", fmt.Errorf("%s --version printed nothing", binary)
	}
	return first, nil
}

func installVendored(ctx context.Context, opts Options, dest string, smoke func(string) error) error {
	version := opts.Version
	if version == "" {
		version = PinnedVersion
	}
	base := opts.BaseURL
	if base == "" {
		base = defaultBaseURL
	}
	hc := opts.HTTP
	if hc == nil {
		hc = netfetch.Client(4 * time.Minute)
	}

	name := fmt.Sprintf("naive-%s-linux-%s", version, runtime.GOARCH)
	assetURL := fmt.Sprintf("%s/%s/%s", strings.TrimRight(base, "/"), version, name)

	wantSum, err := fetchExpectedSum(ctx, hc, assetURL+".sha256", name)
	if err != nil {
		return fmt.Errorf("checksum for %s: %w", name, err)
	}

	// Directory first, then a guaranteed-unique temp name inside it --
	// INST-02: the old fixed `dest + ".keenetic-xray.tmp"` let two
	// concurrent ensure/update calls for the same dest (a second
	// install.sh run before the first finishes, a manual CLI invocation
	// racing the daemon's own reconcile) corrupt each other's download by
	// writing the same file; and MkdirAll used to run *after* the
	// download attempt, so a not-yet-existing destination directory made
	// the very first write fail before MkdirAll ever got a chance to
	// create it.
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(dest), filepath.Base(dest)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	_ = tmpFile.Close()  // downloadVerified reopens it -- CreateTemp only reserves the unique name
	defer os.Remove(tmp) // no-op once the rename below succeeds; covers every early return below in one place

	if err := downloadVerified(ctx, hc, assetURL, tmp, wantSum); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := smoke(tmp); err != nil {
		return fmt.Errorf("%s downloaded and verified but does not run (packed binary may be incompatible with this router): %w", name, err)
	}
	return atomicfile.Replace(tmp, dest)
}

// fetchExpectedSum pulls the sha256sum-format checksum file and returns
// the hash whose filename column equals want.
func fetchExpectedSum(ctx context.Context, hc *http.Client, url, want string) (string, error) {
	body, err := httpGet(ctx, hc, url, 64<<10)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == want {
			if len(fields[0]) != 64 {
				return "", fmt.Errorf("malformed checksum line %q", line)
			}
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum for %q in %s", want, url)
}

func downloadVerified(ctx context.Context, hc *http.Client, url, dest, wantSum string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: status %s", url, resp.Status)
	}

	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxAssetBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("writing %s: %w", dest, copyErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if n > maxAssetBytes {
		return fmt.Errorf("%s exceeds the %d byte limit", url, maxAssetBytes)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSum {
		return fmt.Errorf("%s checksum mismatch: got %s, want %s", url, got, wantSum)
	}
	return nil
}

func httpGet(ctx context.Context, hc *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}
