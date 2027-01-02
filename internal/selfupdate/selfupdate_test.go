package selfupdate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMarker_RoundTripAndClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "self-update.json")
	if _, ok := ReadMarker(path); ok {
		t.Fatal("ReadMarker on a missing file should be ok=false")
	}
	m := Marker{PrevVersion: "0.27.0", IPKURL: "https://x/y.ipk", Arch: "aarch64-3.10", StartedAt: time.Now().Truncate(time.Second)}
	if err := WriteMarker(path, m); err != nil {
		t.Fatalf("WriteMarker: %v", err)
	}
	got, ok := ReadMarker(path)
	if !ok || got.PrevVersion != "0.27.0" || got.IPKURL != "https://x/y.ipk" || got.Arch != "aarch64-3.10" {
		t.Fatalf("round-trip = %+v ok=%v", got, ok)
	}
	if err := ClearMarker(path); err != nil {
		t.Fatalf("ClearMarker: %v", err)
	}
	if err := ClearMarker(path); err != nil {
		t.Errorf("ClearMarker on an already-gone file should be a no-op, got %v", err)
	}
}

func TestReadMarker_MalformedAndEmptyURL(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"bad.json":   "{not json",
		"nourl.json": `{"prev_version":"0.1.0"}`,
	} {
		p := filepath.Join(dir, name)
		if err := writeRaw(p, body); err != nil {
			t.Fatal(err)
		}
		if _, ok := ReadMarker(p); ok {
			t.Errorf("%s: ReadMarker should be ok=false", name)
		}
	}
}

func TestDetectArch(t *testing.T) {
	cases := []struct {
		name, out, want string
		runErr          bool
		wantErr         bool
	}{
		{"aarch64", "arch all 1\narch aarch64-3.10 10\n", "aarch64-3.10", false, false},
		{"mipsel", "arch noarch 1\narch mipsel-3.4 10\n", "mipsel-3.4", false, false},
		{"priority aarch64 wins order", "arch mipsel-3.4 10\narch aarch64-3.10 10\n", "aarch64-3.10", false, false},
		{"unsupported", "arch all 1\narch x86_64 10\n", "", false, true},
		{"opkg failed", "", "", true, true},
	}
	for _, c := range cases {
		got, err := DetectArch(func(args ...string) (string, error) {
			if c.runErr {
				return "", errors.New("opkg exploded")
			}
			return c.out, nil
		})
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", c.name, err, c.wantErr)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestIPKURL(t *testing.T) {
	want := "https://github.com/kuzzrus/keenetic-xray-go/releases/download/v0.27.0/keenetic-xray_0.27.0-1_aarch64-3.10.ipk"
	if got := IPKURL("0.27.0", "aarch64-3.10"); got != want {
		t.Errorf("IPKURL = %q, want %q", got, want)
	}
	if got := IPKURL("v0.27.0", "mipsel-3.4"); got != "https://github.com/kuzzrus/keenetic-xray-go/releases/download/v0.27.0/keenetic-xray_0.27.0-1_mipsel-3.4.ipk" {
		t.Errorf("leading v not trimmed: %q", got)
	}
}

func TestNewMarker(t *testing.T) {
	m, err := NewMarker("v1.2.3", "", nil, func(...string) (string, error) { return "arch aarch64-3.10 10\n", nil })
	if err != nil {
		t.Fatalf("NewMarker: %v", err)
	}
	if m.PrevVersion != "1.2.3" || m.Arch != "aarch64-3.10" || m.From() != "1.2.3" {
		t.Errorf("marker = %+v", m)
	}
	if m.IPKURL != IPKURL("1.2.3", "aarch64-3.10") {
		t.Errorf("IPKURL = %q", m.IPKURL)
	}
	if time.Since(m.StartedAt) > time.Minute {
		t.Errorf("StartedAt not recent: %v", m.StartedAt)
	}
}

// The way back is the last version seen working, not the one "update" was
// pressed on: a version that did not come up must not become it.
func TestNewMarker_KeepsTheWayBack(t *testing.T) {
	back := &Good{Version: "1.2.2", IPKURL: PackageURL("1.2.2", "mipsel-3.4", true), Arch: "mipsel-3.4", SHA256: "abc"}
	noOpkg := func(...string) (string, error) { return "", errors.New("opkg must not be asked") }
	m, err := NewMarker("v1.2.3", "", back, noOpkg)
	if err != nil {
		t.Fatalf("NewMarker: %v", err)
	}
	if m.PrevVersion != "1.2.2" || m.IPKURL != back.IPKURL || m.SHA256 != "abc" || m.Arch != "mipsel-3.4" {
		t.Errorf("the way back is not the one given: %+v", m)
	}
	if m.From() != "1.2.3" {
		t.Errorf("From() = %q, want the running version 1.2.3", m.From())
	}
}

// elf is the beginning of a program as Unpacked looks at it: packed by UPX, or
// not.
func elf(t *testing.T, packed bool) string {
	t.Helper()
	head := make([]byte, 1024)
	copy(head, "\x7fELF")
	if packed {
		copy(head[152:], "UPX!") // where UPX 4.2.2 puts it for mipsel; 236 for aarch64
	}
	p := filepath.Join(t.TempDir(), "keenetic-xray")
	if err := os.WriteFile(p, head, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// A router with 128 MB of RAM runs the program unpacked, and a rollback has to
// bring that package back: the packed one may not start there.
func TestInstalled_IsThePackageThatIsThere(t *testing.T) {
	const base = "https://github.com/kuzzrus/keenetic-xray-go/releases/download/v0.32.140/keenetic-xray_0.32.140-1_"
	cases := []struct {
		name   string
		packed bool
		arch   string
		want   string
	}{
		{"mipsel, packed", true, "mipsel-3.4", base + "mipsel-3.4.ipk"},
		{"mipsel, unpacked", false, "mipsel-3.4", base + "mipsel-3.4_unpacked.ipk"},
		{"aarch64, packed", true, "aarch64-3.10", base + "aarch64-3.10.ipk"},
		// A release has no unpacked package for aarch64: a program put there by
		// hand goes back as the ordinary one.
		{"aarch64, unpacked", false, "aarch64-3.10", base + "aarch64-3.10.ipk"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := Installed("v0.32.140", elf(t, tc.packed), tc.arch)
			if g.IPKURL != tc.want || g.Version != "0.32.140" || g.Arch != tc.arch {
				t.Errorf("Installed = %+v, want the package %s", g, tc.want)
			}
		})
	}
	if Unpacked(filepath.Join(t.TempDir(), "none")) {
		t.Error("a program that cannot be read counts as unpacked")
	}
}

func TestGood_RoundTrip(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "self-update.json")
	if _, ok := ReadGood(GoodPath(marker)); ok {
		t.Fatal("ReadGood on a missing file should report !ok")
	}
	g := Good{Version: "0.32.140", IPKURL: IPKURL("0.32.140", "mipsel-3.4"), Arch: "mipsel-3.4", SHA256: "abc", At: time.Now().Truncate(time.Second)}
	if err := WriteGood(GoodPath(marker), g); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadGood(GoodPath(marker))
	if !ok || got.Version != g.Version || got.IPKURL != g.IPKURL || got.SHA256 != g.SHA256 || !got.At.Equal(g.At) {
		t.Errorf("round-trip: got %+v ok=%v, want %+v", got, ok, g)
	}
	if filepath.Dir(GoodPath(marker)) != filepath.Dir(marker) {
		t.Errorf("GoodPath(%s) = %s: not next to the marker", marker, GoodPath(marker))
	}
}

// NoteGood keeps the sum of the package as it was while the version worked.
func TestNoteGood(t *testing.T) {
	path := GoodPath(filepath.Join(t.TempDir(), "self-update.json"))
	g := Installed("0.32.140", elf(t, true), "mipsel-3.4")
	asked := 0
	sums := func(_ context.Context, url string) ([]byte, error) {
		asked++
		if url != ChecksumsURL("0.32.140") {
			t.Errorf("asked for %s", url)
		}
		return []byte(sumOf([]byte("other")) + "  other.ipk\n" + sumOf([]byte("ipk")) + "  keenetic-xray_0.32.140-1_mipsel-3.4.ipk\n"), nil
	}
	down := func(context.Context, string) ([]byte, error) { asked++; return nil, errors.New("no network") }

	// No checksums.txt to be had: noted all the same, without a sum.
	if err := NoteGood(context.Background(), path, g, down); err != nil {
		t.Fatal(err)
	}
	if got, ok := ReadGood(path); !ok || got.Version != "0.32.140" || got.SHA256 != "" {
		t.Fatalf("noted without a network: %+v ok=%v", got, ok)
	}
	// The next time it is there: the sum is added.
	if err := NoteGood(context.Background(), path, g, sums); err != nil {
		t.Fatal(err)
	}
	if got, _ := ReadGood(path); got.SHA256 != sumOf([]byte("ipk")) {
		t.Fatalf("sha256 = %q, want the release's", got.SHA256)
	}
	// And once it is all there, nobody is asked again.
	asked = 0
	if err := NoteGood(context.Background(), path, g, sums); err != nil || asked != 0 {
		t.Errorf("a version noted already: err=%v, checksums.txt asked for %d times", err, asked)
	}
}

func TestWayBack(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "self-update.json")
	if WayBack(marker, "v1.2.3") != nil {
		t.Error("nothing noted and no marker: there is no way back but the running version")
	}
	// An update 1.2.2 -> 1.2.3 that did not come up, on a router that has no
	// version noted yet: its marker is the way back.
	writeMarkerT(t, marker, Marker{PrevVersion: "1.2.2", IPKURL: IPKURL("1.2.2", "mipsel-3.4"), Arch: "mipsel-3.4", StartedAt: time.Now()})
	if g := WayBack(marker, "v1.2.3"); g == nil || g.Version != "1.2.2" {
		t.Errorf("WayBack = %+v, want what the unfinished update was leaving", g)
	}
	// A marker that names the running version says nothing.
	if WayBack(marker, "1.2.2") != nil {
		t.Error("a marker of the running version is no way back")
	}
	// What was seen working wins.
	if err := WriteGood(GoodPath(marker), Good{Version: "1.2.1", IPKURL: IPKURL("1.2.1", "mipsel-3.4"), Arch: "mipsel-3.4"}); err != nil {
		t.Fatal(err)
	}
	if g := WayBack(marker, "v1.2.3"); g == nil || g.Version != "1.2.1" {
		t.Errorf("WayBack = %+v, want the version seen working", g)
	}
}

// With the marker gone -- the update was long ago, or a restart took it -- the
// way back is still there.
func TestPrepareRollback_CacheAndNetwork(t *testing.T) {
	for _, tc := range []struct {
		name, candidate, downloaded string
		fetch, install              bool
	}{
		{"offline", "good", "", false, true},
		{"no room for cache", "", "good", true, true},
		{"stale cache", "stale", "good", true, true},
		{"corrupt download", "", "bad", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "self-update.json")
			m := Marker{PrevVersion: "0.32.144", IPKURL: PackageURL("0.32.144", "mipsel-3.4", true)}
			if tc.candidate != "" {
				if err := writeRaw(filepath.Join(dir, "watchdog-next.ipk"), tc.candidate); err != nil {
					t.Fatal(err)
				}
			}
			get := func(_ context.Context, url string, _ int64) ([]byte, error) {
				if url != ChecksumsURL(m.PrevVersion) {
					t.Fatal(url)
				}
				return []byte(sumOf([]byte("good")) + "  " + path.Base(m.IPKURL) + "\n"), nil
			}
			if !prepareRollback(context.Background(), marker, &m, get) || m.SHA256 != sumOf([]byte("good")) {
				t.Fatalf("missing digest: %q", m.SHA256)
			}
			writeMarkerT(t, marker, m)
			fetched, installed := false, false
			err := Rollback(context.Background(), marker, RollbackOptions{
				DownloadPath: filepath.Join(dir, "download.ipk"),
				Fetch: func(_ context.Context, url, dest string) error {
					fetched = true
					if url != m.IPKURL {
						t.Fatal(url)
					}
					return writeRaw(dest, tc.downloaded)
				},
				OpkgInstall: func(_ context.Context, ipk string) error {
					installed = true
					if !matchesPackage(ipk, m.SHA256) {
						t.Fatal("wrong bytes passed to opkg")
					}
					return nil
				},
			})
			if fetched != tc.fetch || installed != tc.install || (err == nil) != tc.install {
				t.Fatalf("fetch %v, install %v, err %v", fetched, installed, err)
			}
		})
	}
}

func TestPrepareRollback_PrunesOnlyStaleCache(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "watchdog-rollback.ipk")
	m := Marker{SHA256: sumOf([]byte("good"))}
	for _, s := range []string{"old", "good"} {
		if err := writeRaw(cache, s); err != nil {
			t.Fatal(err)
		}
		if !prepareRollback(t.Context(), filepath.Join(dir, "marker"), &m, nil) {
			t.Fatal("lost pinned digest")
		}
		got, err := os.ReadFile(cache)
		if s == "old" && !os.IsNotExist(err) || s == "good" && string(got) != "good" {
			t.Fatalf("cache %s: %q, %v", s, got, err)
		}
	}
}

func TestPrepareRollback_BadSums(t *testing.T) {
	name := "x.ipk"
	row := strings.Repeat("a", 64) + "  " + name + "\n"
	for _, sums := range []string{"", "bad  x.ipk", row + row, row + "not a list", strings.ReplaceAll(row, "x.ipk", "y.ipk")} {
		m := Marker{PrevVersion: "0.32.144", IPKURL: "https://example.invalid/" + name}
		get := func(context.Context, string, int64) ([]byte, error) { return []byte(sums), nil }
		if prepareRollback(context.Background(), filepath.Join(t.TempDir(), "marker"), &m, get) || m.SHA256 != "" {
			t.Errorf("accepted %q", sums)
		}
	}
}

func TestRollback_ToTheLastGoodVersionWithoutAMarker(t *testing.T) {
	const ipkBody = "ipk-bytes"
	marker := filepath.Join(t.TempDir(), "self-update.json")
	g := Good{Version: "0.32.139", IPKURL: PackageURL("0.32.139", "mipsel-3.4", true), Arch: "mipsel-3.4", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(ipkBody)))}
	if err := WriteGood(GoodPath(marker), g); err != nil {
		t.Fatal(err)
	}
	var fetched []string
	opts := RollbackOptions{
		DownloadPath: filepath.Join(t.TempDir(), "rb.ipk"),
		Fetch: func(_ context.Context, url, dest string) error {
			fetched = append(fetched, url)
			return writeRaw(dest, ipkBody)
		},
		OpkgInstall: func(context.Context, string) error { return nil },
	}

	opts.Running = "v0.32.139"
	if err := Rollback(context.Background(), marker, opts); err == nil {
		t.Error("the version seen working is the one installed: there is nowhere to go back to")
	}
	opts.Running = "v0.32.140"
	if err := Rollback(context.Background(), marker, opts); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	// The unpacked package, and no checksums.txt: the sum was noted.
	if len(fetched) != 1 || fetched[0] != g.IPKURL {
		t.Errorf("fetched %q, want only %s", fetched, g.IPKURL)
	}
	if _, ok := ReadGood(GoodPath(marker)); !ok {
		t.Error("the version seen working is forgotten after the rollback to it")
	}
}

func TestRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")

	// no marker -> error
	if err := Rollback(context.Background(), path, RollbackOptions{}); err == nil {
		t.Error("Rollback with no marker should error")
	}

	m := Marker{PrevVersion: "0.26.6", IPKURL: "https://host/keenetic-xray_0.26.6-1_aarch64-3.10.ipk", Arch: "aarch64-3.10", StartedAt: time.Now()}
	writeMarkerT(t, path, m)

	var fetchedURL, fetchedDest, installedPath string
	opts := RollbackOptions{
		DownloadPath: filepath.Join(t.TempDir(), "rb.ipk"),
		Fetch: func(_ context.Context, url, dest string) error {
			if url == ChecksumsURL(m.PrevVersion) {
				// a release older than REL-01: its sums are of the archives alone, it installs unverified
				return writeRaw(dest, strings.Repeat("a", 64)+"  keenetic-xray_0.26.6_linux_arm64.tar.gz\n")
			}
			fetchedURL, fetchedDest = url, dest
			return writeRaw(dest, "ipk-bytes")
		},
		OpkgInstall: func(_ context.Context, p string) error { installedPath = p; return nil },
	}
	if err := Rollback(context.Background(), path, opts); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if fetchedURL != m.IPKURL || fetchedDest != opts.DownloadPath || installedPath != opts.DownloadPath {
		t.Errorf("fetch/install wiring wrong: url=%q dest=%q install=%q", fetchedURL, fetchedDest, installedPath)
	}
	if _, ok := ReadMarker(path); ok {
		t.Error("marker should be cleared after a successful rollback")
	}

	// fetch failure: marker must survive. DownloadPath is set in every
	// case -- the default is /opt/keenetic-xray-rollback.ipk, and a test
	// has no business writing there (2026-09-27 external review, N3).
	writeMarkerT(t, path, m)
	err := Rollback(context.Background(), path, RollbackOptions{
		DownloadPath: filepath.Join(t.TempDir(), "rb.ipk"),
		Fetch:        func(context.Context, string, string) error { return errors.New("network down") },
	})
	if err == nil {
		t.Error("Rollback should propagate a fetch error")
	}
	if _, ok := ReadMarker(path); !ok {
		t.Error("marker must survive a failed rollback so it can be retried")
	}

	// install failure: marker must survive
	writeMarkerT(t, path, m)
	err = Rollback(context.Background(), path, RollbackOptions{
		DownloadPath: filepath.Join(t.TempDir(), "rb.ipk"),
		Fetch:        func(_ context.Context, _, dest string) error { return writeRaw(dest, "x") },
		OpkgInstall:  func(context.Context, string) error { return errors.New("opkg refused") },
	})
	if err == nil {
		t.Error("Rollback should propagate an opkg error")
	}
	if _, ok := ReadMarker(path); !ok {
		t.Error("marker must survive a failed opkg install")
	}
}

func writeMarkerT(t *testing.T, path string, m Marker) {
	t.Helper()
	if err := WriteMarker(path, m); err != nil {
		t.Fatalf("WriteMarker: %v", err)
	}
}

func writeRaw(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o644)
}

// sumOf is the sha256 a marker carries for a package with this body.
func sumOf(body []byte) string { return fmt.Sprintf("%x", sha256.Sum256(body)) }

// TestRollback_ChecksumVerified is R-4: the rollback .ipk is checked
// against checksums.txt of the release it came from, or against the sum
// noted while that version worked. A mismatch stops the rollback before
// opkg ever sees the file, keeping the marker for a retry; so does a sum
// that cannot be had. Only a release from before the packages were in
// checksums.txt goes in unchecked, and only when that file was read.
func TestRollback_ChecksumVerified(t *testing.T) {
	const ipkBody = "ipk-bytes"
	goodSum := fmt.Sprintf("%x", sha256.Sum256([]byte(ipkBody)))
	newer := Marker{PrevVersion: "0.32.84", IPKURL: IPKURL("0.32.84", "aarch64-3.10"), Arch: "aarch64-3.10", StartedAt: time.Now()}
	older := Marker{PrevVersion: "0.32.41", IPKURL: IPKURL("0.32.41", "aarch64-3.10"), Arch: "aarch64-3.10", StartedAt: time.Now()}
	noted, wrong := newer, newer
	noted.SHA256, wrong.SHA256 = goodSum, strings.Repeat("0", 64)
	name := path.Base(newer.IPKURL)
	const unreachable = "\x00unreachable"
	other := strings.Repeat("a", 64) + "  something-else.ipk\n" // a list of sums, none of them this package's

	cases := []struct {
		name      string
		m         Marker
		sums      string
		wantErr   bool
		installed bool
	}{
		{"match", newer, goodSum + "  " + name + "\n", false, true},
		{"match, binary-mode line among others", newer, strings.Repeat("a", 64) + "  keenetic-xray_0.32.84_linux_arm64.tar.gz\n" + goodSum + " *" + name + "\n", false, true},
		{"mismatch", newer, strings.Repeat("0", 64) + "  " + name + "\n", true, false},
		{"no line for it", newer, other, true, false},
		{"checksums.txt cannot be had", newer, unreachable, true, false},
		{"a release from before the sums, no line", older, other, false, true},
		// What came in place of the list says nothing about what the list
		// has: each of these used to pass for "no line", and the package went
		// in unchecked.
		{"a release from before the sums, an empty answer", older, "", true, false},
		{"a release from before the sums, a page in place of the list", older, "<html><body>Sign in to continue</body></html>\n", true, false},
		{"a release from before the sums, a list that was cut", older, other + goodSum[:40] + "\n", true, false},
		{"a release from before the sums, a line for it that is no sum", older, other + goodSum + "  " + path.Base(older.IPKURL) + " extra\n", true, false},
		{"a release from before the sums, a sum of nothing", older, other + goodSum + " *\n", true, false},
		// Not the same as "has no line": that it cannot be fetched may be
		// somebody's doing, and then the package is theirs too.
		{"a release from before the sums, checksums.txt cannot be had", older, unreachable, true, false},
		{"the sum noted while it worked, and no checksums.txt", noted, unreachable, false, true},
		{"the sum noted while it worked does not match", wrong, goodSum + "  " + name + "\n", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.m
			marker := filepath.Join(t.TempDir(), "self-update.json")
			writeMarkerT(t, marker, m)
			installed := false
			err := Rollback(context.Background(), marker, RollbackOptions{
				DownloadPath: filepath.Join(t.TempDir(), "rb.ipk"),
				Fetch: func(_ context.Context, url, dest string) error {
					switch url {
					case m.IPKURL:
						return writeRaw(dest, ipkBody)
					case ChecksumsURL(m.PrevVersion):
						if tc.sums == unreachable {
							return errors.New("404")
						}
						return writeRaw(dest, tc.sums)
					}
					return fmt.Errorf("unexpected fetch of %s", url)
				},
				OpkgInstall: func(context.Context, string) error { installed = true; return nil },
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("Rollback err = %v, want error %v", err, tc.wantErr)
			}
			if installed != tc.installed {
				t.Errorf("opkg install ran = %v, want %v", installed, tc.installed)
			}
			if _, ok := ReadMarker(marker); ok != tc.wantErr {
				t.Errorf("marker kept = %v, want %v (kept only when the rollback didn't happen)", ok, tc.wantErr)
			}
		})
	}
}

func TestChecksumsURL(t *testing.T) {
	want := "https://github.com/kuzzrus/keenetic-xray-go/releases/download/v0.32.84/checksums.txt"
	for _, v := range []string{"0.32.84", "v0.32.84"} {
		if got := ChecksumsURL(v); got != want {
			t.Errorf("ChecksumsURL(%q) = %q, want %q", v, got, want)
		}
	}
}

// opkg removes the old package before it unpacks the new one: with too little flash
// for that a rollback leaves a router without a program (2026-12-26, ~22 MB of
// flash). Better none at all.
func TestRollback_RefusedWhereItDoesNotFit(t *testing.T) {
	const pkg, old = 3 << 20, 3 << 20
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		free    int64
		err     error
		running bool // the program that is being replaced is the one that does it
		wantErr bool
	}{
		{"in the place of the old one", 600 << 10, nil, false, false},
		{"not even there", 400 << 10, nil, false, true},
		{"the running program keeps its place", 600 << 10, nil, true, true},
		{"room for both", 4 << 20, nil, true, false},
		{"no telling", 0, errors.New("no statfs here"), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			marker, program := filepath.Join(dir, "self-update.json"), filepath.Join(dir, "keenetic-xray")
			if tc.running {
				if runtime.GOOS != "linux" {
					t.Skip("needs /proc")
				}
				program = self
			} else if err := os.WriteFile(program, make([]byte, old), 0o755); err != nil {
				t.Fatal(err)
			}
			writeMarkerT(t, marker, Marker{PrevVersion: "0.32.128", IPKURL: "https://host/x.ipk", StartedAt: time.Now(), SHA256: sumOf(make([]byte, pkg))})
			installed := false
			ipk := filepath.Join(dir, "rb.ipk")
			err := Rollback(context.Background(), marker, RollbackOptions{
				DownloadPath: ipk, Program: program, OpkgDir: filepath.Join(dir, "opkg"),
				Fetch:       func(_ context.Context, _, dest string) error { return os.WriteFile(dest, make([]byte, pkg), 0o644) },
				OpkgInstall: func(context.Context, string) error { installed = true; return nil },
				free:        func(string, int64) (int64, error) { return tc.free, tc.err },
			})
			if (err != nil) != tc.wantErr || installed == tc.wantErr {
				t.Errorf("err = %v, opkg ran = %v; want refused = %v", err, installed, tc.wantErr)
			}
			if _, serr := os.Stat(ipk); !os.IsNotExist(serr) {
				t.Error("the downloaded package was left behind")
			}
		})
	}
}

// A download that took most of the caller's time must not have opkg killed half-way.
func TestRollback_OpkgHasItsOwnTime(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "self-update.json")
	writeMarkerT(t, marker, Marker{PrevVersion: "0.32.128", IPKURL: "https://host/x.ipk", StartedAt: time.Now(), SHA256: sumOf([]byte("ipk"))})
	ctx, cancel := context.WithCancel(context.Background())
	var left time.Duration
	err := Rollback(ctx, marker, RollbackOptions{
		DownloadPath: filepath.Join(dir, "rb.ipk"), Program: filepath.Join(dir, "none"), OpkgDir: filepath.Join(dir, "opkg"),
		Fetch: func(_ context.Context, _, dest string) error { return writeRaw(dest, "ipk") },
		OpkgInstall: func(ictx context.Context, _ string) error {
			cancel()
			until, _ := ictx.Deadline()
			left = time.Until(until)
			return ictx.Err()
		},
	})
	if err != nil || left < 5*time.Minute {
		t.Errorf("err = %v, %s left for opkg; want it to outlive the caller's deadline", err, left)
	}
}

// "Update" may be pressed again while the daemon watches how the last update
// fared. The marker that is there then is the new update's, with the way back
// that it names, and is not cleared for the old one.
func TestClearMarkerOf_LeavesTheMarkerOfALaterUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	first := Marker{PrevVersion: "1.0.0", IPKURL: "https://h/a.ipk", Arch: "aarch64-3.10", StartedAt: time.Now().Add(-time.Hour).Truncate(time.Second)}
	writeMarkerT(t, path, first)
	read, ok := ReadMarker(path)
	if !ok {
		t.Fatal("the marker just written is not read")
	}

	later := Marker{PrevVersion: "1.0.1", IPKURL: "https://h/b.ipk", Arch: "aarch64-3.10", StartedAt: time.Now().Truncate(time.Second)}
	writeMarkerT(t, path, later)
	if err := ClearMarkerOf(path, read); err != nil {
		t.Fatal(err)
	}
	if now, ok := ReadMarker(path); !ok || now.PrevVersion != "1.0.1" {
		t.Fatalf("the marker of the later update: %+v, there %v; want it left", now, ok)
	}

	if err := ClearMarkerOf(path, later); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadMarker(path); ok {
		t.Error("its own marker was not cleared")
	}
	if err := ClearMarkerOf(path, later); err != nil {
		t.Errorf("with no marker: %v", err)
	}
}

// An update that installed nothing puts back the marker it found. Whose the
// marker is by then is looked at and acted on in one go, and only a marker
// that is the update's own is replaced.
func TestReplaceMarkerOf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	at := time.Now().Truncate(time.Second)
	before := Marker{PrevVersion: "1.0.0", IPKURL: "https://h/a.ipk", Arch: "aarch64-3.10", StartedAt: at.Add(-time.Hour)}
	mine := Marker{PrevVersion: "1.0.1", IPKURL: "https://h/b.ipk", Arch: "aarch64-3.10", StartedAt: at}
	later := Marker{PrevVersion: "1.0.2", IPKURL: "https://h/c.ipk", Arch: "aarch64-3.10", StartedAt: at.Add(time.Minute)}
	version := func() string {
		m, _ := ReadMarker(path)
		return m.PrevVersion
	}

	writeMarkerT(t, path, mine)
	if err := ReplaceMarkerOf(path, mine, &before); err != nil || version() != "1.0.0" {
		t.Errorf("its own marker: %v, and the marker is of %q; want the one from before put back", err, version())
	}
	writeMarkerT(t, path, later)
	if err := ReplaceMarkerOf(path, mine, &before); err != nil || version() != "1.0.2" {
		t.Errorf("the marker of a later update: %v, and the marker is of %q; want it left", err, version())
	}
	// One that cannot be read is nobody's to replace or to remove.
	if err := writeRaw(path, "{ half a marker"); err != nil {
		t.Fatal(err)
	}
	for _, with := range []*Marker{&before, nil} {
		if err := ReplaceMarkerOf(path, mine, with); err != nil {
			t.Error(err)
		}
		if b, _ := os.ReadFile(path); string(b) != "{ half a marker" {
			t.Errorf("a marker that cannot be read became %q", b)
		}
	}
	// With none there, the one from before is put back all the same.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceMarkerOf(path, mine, &before); err != nil || version() != "1.0.0" {
		t.Errorf("with no marker: %v, and the marker is of %q", err, version())
	}
}

// Whose the marker is and what is done about it are one step. Between the two
// the marker of an update that begins just then could come in, and went with
// the one that was looked at. It takes two goroutines to meet, so there are
// four hundred rounds of them: without the lock that was enough to fail the
// test in each of thirty runs.
func TestClearMarkerOf_AgainstAnUpdateThatBeginsJustThen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	at := time.Now().Truncate(time.Second)
	mine := Marker{PrevVersion: "1.0.1", IPKURL: "https://h/b.ipk", Arch: "aarch64-3.10", StartedAt: at}
	for round := range 400 {
		later := Marker{PrevVersion: "1.0.2", IPKURL: "https://h/c.ipk", Arch: "aarch64-3.10", StartedAt: at.Add(time.Duration(round+1) * time.Minute)}
		writeMarkerT(t, path, mine)
		var both sync.WaitGroup
		both.Go(func() {
			if err := ClearMarkerOf(path, mine); err != nil {
				t.Error(err)
			}
		})
		both.Go(func() {
			if err := WriteMarker(path, later); err != nil {
				t.Error(err)
			}
		})
		both.Wait()
		if now, ok := ReadMarker(path); !ok || !now.StartedAt.Equal(later.StartedAt) {
			t.Fatalf("round %d: the marker of the update that began meanwhile is gone (there is one: %v, of %q)", round, ok, now.PrevVersion)
		}
	}
}

// A rollback clears the marker it went by. "Update" pressed while it was at it
// has written another, and that one stays.
func TestRollback_LeavesTheMarkerOfAnUpdateBegunMeanwhile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "self-update.json")
	m := Marker{PrevVersion: "0.26.6", IPKURL: "https://host/keenetic-xray_0.26.6-1_aarch64-3.10.ipk", Arch: "aarch64-3.10", StartedAt: time.Now().Add(-time.Minute)}
	writeMarkerT(t, path, m)
	later := Marker{PrevVersion: "0.27.0", IPKURL: "https://host/keenetic-xray_0.27.0-1_aarch64-3.10.ipk", Arch: "aarch64-3.10", StartedAt: time.Now()}
	err := Rollback(context.Background(), path, RollbackOptions{
		DownloadPath: filepath.Join(t.TempDir(), "rb.ipk"),
		Fetch: func(_ context.Context, url, dest string) error {
			if url == ChecksumsURL(m.PrevVersion) {
				return writeRaw(dest, strings.Repeat("a", 64)+"  keenetic-xray_0.26.6_linux_arm64.tar.gz\n")
			}
			return writeRaw(dest, "ipk-bytes")
		},
		OpkgInstall: func(context.Context, string) error { return WriteMarker(path, later) },
	})
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if now, ok := ReadMarker(path); !ok || now.PrevVersion != "0.27.0" {
		t.Errorf("the marker of the update begun meanwhile: %+v, there %v; want it left", now, ok)
	}
}
