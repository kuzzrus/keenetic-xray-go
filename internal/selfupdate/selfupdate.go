// Package selfupdate backs the router agent's "update myself" flow with
// a rollback path. Before it re-runs install.sh (which pulls the *latest*
// release .ipk), the agent drops a marker recording the version it's
// leaving and the exact .ipk URL to get back to it. After the swap the
// daemon watches itself come up; if it doesn't, the operator gets one
// loud message with a ready `keenetic-xray internal self-rollback`
// command, and that command reinstalls the marked .ipk.
package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/netfetch"
	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
)

// Repo is the GitHub owner/repo the release .ipk assets live under.
const Repo = "kuzzrus/keenetic-xray-go"

// Marker is what the agent writes before triggering an update, so a
// post-update health check (or a manual rollback) can get back to a build
// that worked. It is one attempt: the way back itself is Good, and an
// attempt only carries a copy of it.
type Marker struct {
	PrevVersion string    `json:"prev_version"` // where a rollback goes, e.g. "0.27.0" (no leading v)
	IPKURL      string    `json:"ipk_url"`
	Arch        string    `json:"arch"` // "aarch64-3.10" | "mipsel-3.4"
	StartedAt   time.Time `json:"started_at"`

	// SHA256 of that package, if it was noted while the version worked.
	// "" -> Rollback asks the release's checksums.txt.
	SHA256 string `json:"sha256,omitempty"`
	// FromVersion is what ran when the update began, where that is not
	// PrevVersion: a version that never came up is not the way back, so an
	// update started from one keeps the way back it had.
	FromVersion string `json:"from_version,omitempty"`
	// Program is what the installed program was then (ProgramStamp). Still
	// the same afterwards: the installer did not get to replace it.
	Program string `json:"program,omitempty"`
}

// From is the version that ran when the update began.
func (m Marker) From() string {
	if m.FromVersion != "" {
		return m.FromVersion
	}
	return m.PrevVersion
}

// WriteMarker saves m atomically (0644 -- it holds no secrets, only a
// public release URL).
func WriteMarker(path string, m Marker) error {
	markerMu.Lock()
	defer markerMu.Unlock()
	return writeJSON(path, m)
}

// markerMu is held from looking whose the marker is to replacing or removing
// it. Those who do both are in one process, the daemon: the bot's update, and
// the watch of the update before it. Between the look and the removal the
// other one's marker could come in, and went.
var markerMu sync.Mutex

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadMarker loads the marker; ok is false when there is none or it's
// unreadable/malformed.
func ReadMarker(path string) (m Marker, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Marker{}, false
	}
	if err := json.Unmarshal(b, &m); err != nil || m.IPKURL == "" {
		return Marker{}, false
	}
	return m, true
}

// ClearMarkerOf removes the marker if it is still m's: that of the update which
// began when m says. "Update" may have been pressed again since m was read, and
// the marker that is there then is that update's, with the way back it names.
func ClearMarkerOf(path string, m Marker) error { return ReplaceMarkerOf(path, m, nil) }

// ReplaceMarkerOf puts with in the place of m's marker, or nothing for nil: the
// marker an update found when it began, put back when it has installed
// nothing. A marker that is not m's by now is left as it is, and so is one
// that cannot be read: whose that is, there is no telling.
func ReplaceMarkerOf(path string, m Marker, with *Marker) error {
	markerMu.Lock()
	defer markerMu.Unlock()
	b, err := os.ReadFile(path)
	if err == nil {
		var now Marker
		if json.Unmarshal(b, &now) != nil || !now.StartedAt.Equal(m.StartedAt) {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return nil
	}
	if with != nil {
		return writeJSON(path, *with)
	}
	return ClearMarker(path)
}

// ClearMarker removes the marker; a missing file is not an error.
func ClearMarker(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// supportedArches is the priority order install.sh itself uses.
var supportedArches = []string{"aarch64-3.10", "mipsel-3.4"}

// DetectArch asks opkg which architecture .ipk it accepts -- the same
// `opkg print-architecture` check install.sh does, so the two can't
// disagree. runOpkg is a seam; nil uses the real `opkg`.
func DetectArch(runOpkg func(args ...string) (string, error)) (string, error) {
	if runOpkg == nil {
		runOpkg = func(args ...string) (string, error) {
			out, err := exec.Command("opkg", args...).Output()
			return string(out), err
		}
	}
	out, err := runOpkg("print-architecture")
	if err != nil {
		return "", fmt.Errorf("opkg print-architecture: %w", err)
	}
	for _, want := range supportedArches {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line) // "arch <name> <priority>"
			if len(f) >= 2 && f[0] == "arch" && f[1] == want {
				return want, nil
			}
		}
	}
	return "", fmt.Errorf("no supported architecture in `opkg print-architecture` (want one of %s)", strings.Join(supportedArches, ", "))
}

// IPKURL is the deterministic release-asset URL for one version+arch,
// e.g. .../releases/download/v0.27.0/keenetic-xray_0.27.0-1_aarch64-3.10.ipk
func IPKURL(version, arch string) string { return PackageURL(version, arch, false) }

// unpackedArch is the one architecture a release has the second package for:
// the program as it was built, without UPX, for the routers with 128 MB of RAM
// (.github/workflows/release.yml; install.sh picks it there).
const unpackedArch = "mipsel-3.4"

// PackageURL is IPKURL for the package a router really has: the unpacked one
// where that is what is installed. A rollback that fetched the packed one
// regardless put back a program such a router may not have the RAM to start.
func PackageURL(version, arch string, unpacked bool) string {
	v := strings.TrimPrefix(version, "v")
	suffix := ""
	if unpacked && arch == unpackedArch {
		suffix = "_unpacked"
	}
	return fmt.Sprintf("https://github.com/%s/releases/download/v%s/keenetic-xray_%s-1_%s%s.ipk", Repo, v, v, arch, suffix)
}

// Unpacked reports whether the program at path is one that UPX has not packed.
// A packed one carries UPX's mark right after its ELF headers: at 152 bytes in
// for mipsel, 236 for aarch64 (UPX 4.2.2, which is what the releases are packed
// with). False where the file cannot be read: the packed package is the
// ordinary one.
func Unpacked(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 1024)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	return bytes.HasPrefix(head, []byte("\x7fELF")) && !bytes.Contains(head, []byte("UPX!"))
}

// RuntimeArch is the opkg architecture of the package this very program came
// in. Unlike DetectArch it asks nobody, so it is safe while opkg runs -- which
// is when a daemon that an install has just started looks.
func RuntimeArch() (string, error) {
	switch runtime.GOARCH {
	case "arm64":
		return "aarch64-3.10", nil
	case "mipsle":
		return "mipsel-3.4", nil
	}
	return "", fmt.Errorf("no package is built for %s", runtime.GOARCH)
}

// Good is the last version that was seen working on this router, with the
// exact package it came in: where a rollback goes. Only a version that has
// come up and passed its check moves it on, never a press of "update" --
// kept in the marker alone, the way back was overwritten by the second press
// after an update that did not come up, and removed by the restart after it.
type Good struct {
	Version string    `json:"version"` // no leading v
	IPKURL  string    `json:"ipk_url"`
	Arch    string    `json:"arch"`
	SHA256  string    `json:"sha256,omitempty"` // of that package; "" if the release's checksums.txt could not be had
	At      time.Time `json:"at"`
}

// GoodPath is where Good is kept: next to the marker.
func GoodPath(markerPath string) string {
	return filepath.Join(filepath.Dir(markerPath), "self-update-good.json")
}

// WriteGood saves g atomically.
func WriteGood(path string, g Good) error { return writeJSON(path, g) }

// ReadGood loads Good; ok is false when there is none or it's unreadable.
func ReadGood(path string) (g Good, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Good{}, false
	}
	if err := json.Unmarshal(b, &g); err != nil || g.Version == "" || g.IPKURL == "" {
		return Good{}, false
	}
	return g, true
}

// Installed describes the package that version came in on this router, as far
// as the program itself tells: its architecture and whether it is packed.
func Installed(version, program, arch string) Good {
	v := strings.TrimPrefix(version, "v")
	return Good{Version: v, IPKURL: PackageURL(v, arch, Unpacked(program)), Arch: arch, At: time.Now()}
}

// NoteGood records that the running version works. get fetches the release's
// checksums.txt for the package's sha256, so that a rollback to it can be
// checked against what the package was while it worked, and needs nothing but
// the package itself; an error from get leaves the sum out. A version that is
// noted already, sum and all, is left alone.
func NoteGood(ctx context.Context, goodPath string, g Good, get func(ctx context.Context, url string) ([]byte, error)) error {
	if old, ok := ReadGood(goodPath); ok && old.Version == g.Version && old.IPKURL == g.IPKURL {
		if old.SHA256 != "" {
			return nil
		}
		g.At = old.At
	}
	if get != nil {
		if sums, err := get(ctx, ChecksumsURL(g.Version)); err == nil {
			g.SHA256, _ = sumIn(string(sums), path.Base(g.IPKURL))
		}
	}
	return WriteGood(goodPath, g)
}

// WayBack is where a rollback would go from the running version: the last one
// seen working, or, on a router that has none noted yet, what an update that
// never came up was leaving. nil: the running version is all there is.
func WayBack(markerPath, running string) *Good {
	if g, ok := ReadGood(GoodPath(markerPath)); ok {
		return &g
	}
	if m, ok := ReadMarker(markerPath); ok && m.PrevVersion != strings.TrimPrefix(running, "v") {
		return &Good{Version: m.PrevVersion, IPKURL: m.IPKURL, Arch: m.Arch, SHA256: m.SHA256}
	}
	return nil
}

// NewMarker builds the marker of an update that begins now from the running
// version (version.Version, may carry a leading "v"), whose program is at
// program. back is WayBack; nil -> the running version itself, in the package
// that is installed, with the arch asked of opkg.
func NewMarker(running, program string, back *Good, runOpkg func(args ...string) (string, error)) (Marker, error) {
	v := strings.TrimPrefix(running, "v")
	m := Marker{StartedAt: time.Now(), Program: ProgramStamp(program)}
	if back == nil {
		arch, err := DetectArch(runOpkg)
		if err != nil {
			return Marker{}, err
		}
		g := Installed(v, program, arch)
		back = &g
	}
	m.PrevVersion, m.IPKURL, m.Arch, m.SHA256 = back.Version, back.IPKURL, back.Arch, back.SHA256
	if back.Version != v {
		m.FromVersion = v
	}
	return m, nil
}

// RollbackOptions carries the seams Rollback needs; all nil-able for the
// real thing.
type RollbackOptions struct {
	Running      string // the version that is installed now; "" -> not known
	DownloadPath string // where the .ipk is fetched to; "" -> /opt/keenetic-xray-rollback.ipk
	OpkgLog      string // where opkg's own output goes; "" -> /opt/var/log/keenetic-xray/rollback.log
	Program      string // the installed program; "" -> /opt/sbin/keenetic-xray
	OpkgDir      string // opkg's own files; "" -> /opt/lib/opkg
	Fetch        func(ctx context.Context, url, dest string) error
	OpkgInstall  func(ctx context.Context, ipkPath string) error
	Log          func(string, ...any)

	free func(dir string, want int64) (int64, error) // test seam; nil -> diskspace.Room
}

const (
	// maxIPK bounds the download; the package is 2.5-3.5 MB.
	maxIPK = 64 << 20
	// flashHeadroom has to stay free next to the program that is going back in.
	flashHeadroom = 512 << 10
	// opkgLimit is for opkg and the package's postinst alone. What a slow download
	// has left of the caller's time is not enough: opkg killed half-way has removed
	// one version and not installed the other.
	opkgLimit = 10 * time.Minute
)

// Rollback downloads the marked .ipk and reinstalls it (forcing the
// downgrade, since opkg won't step back a version on its own). The
// package's own postinst restarts the daemon. On success the marker is
// cleared.
//
// With no marker -- the update is long over, or its marker went with a
// restart -- the way back is the last version seen working, unless that is
// the one installed.
func Rollback(ctx context.Context, markerPath string, o RollbackOptions) error {
	m, ok := ReadMarker(markerPath)
	if !ok {
		g, known := ReadGood(GoodPath(markerPath))
		switch {
		case !known:
			return fmt.Errorf("нет маркера обновления (%s) — откатывать не к чему", markerPath)
		case g.Version == strings.TrimPrefix(o.Running, "v"):
			return fmt.Errorf("стоит %s — последняя версия, которая здесь работала, откатывать не к чему", g.Version)
		}
		m = Marker{PrevVersion: g.Version, IPKURL: g.IPKURL, Arch: g.Arch, SHA256: g.SHA256}
	}
	logf := o.Log
	if logf == nil {
		logf = func(string, ...any) {}
	}
	dest := o.DownloadPath
	if dest == "" {
		dest = "/opt/keenetic-xray-rollback.ipk"
	}
	fetch := o.Fetch
	if fetch == nil {
		fetch = func(ctx context.Context, url, dest string) error { return netfetch.Save(ctx, url, dest, maxIPK) }
	}
	program, opkgDir := o.Program, o.OpkgDir
	if program == "" {
		program = "/opt/sbin/keenetic-xray"
	}
	if opkgDir == "" {
		opkgDir = "/opt/lib/opkg"
	}
	install := o.OpkgInstall
	if install == nil {
		logPath := o.OpkgLog
		if logPath == "" {
			logPath = "/opt/var/log/keenetic-xray/rollback.log"
		}
		install = func(ctx context.Context, ipkPath string) error {
			return opkgInstallToFile(ctx, ipkPath, logPath)
		}
	}

	cache := filepath.Join(filepath.Dir(markerPath), "watchdog-rollback.ipk")
	if matchesPackage(cache, m.SHA256) {
		dest = cache
		logf("откат: использую проверенный локальный пакет")
	} else {
		defer os.Remove(dest)
		logf("откат: качаю %s", m.IPKURL)
		if err := fetch(ctx, m.IPKURL, dest); err != nil {
			return fmt.Errorf("скачивание %s: %w", m.IPKURL, err)
		}
	}
	if err := verifyIPK(ctx, fetch, m, dest, logf); err != nil {
		return err
	}
	if err := fits(dest, program, o.free); err != nil {
		return err
	}

	logf("откат: opkg install %s (форс-даунгрейд до %s)", filepath.Base(dest), m.PrevVersion)
	installed := save(program, opkgDir)
	ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opkgLimit)
	defer cancel()
	if err := install(ictx, dest); err != nil {
		if !lockedOut(err) {
			installed.putBack(logf)
		}
		return err
	}
	_ = ClearMarkerOf(markerPath, m)
	logf("откат до %s выполнен — демон перезапустит postinst пакета", m.PrevVersion)
	return nil
}

// fits refuses a rollback that the flash has no room for. opkg removes the old
// package first and unpacks the new one after that, so finding out from opkg costs
// the router its program: that is what happened on ~22 MB of flash (2026-12-26).
func fits(ipk, program string, free func(string, int64) (int64, error)) error {
	if free == nil {
		free = diskspace.Room
	}
	pkg, err := os.Stat(ipk)
	if err != nil {
		return err
	}
	// The program inside is packed, so it takes about what the package does.
	need := pkg.Size() + flashHeadroom
	have, err := free(filepath.Dir(program), need)
	if err != nil {
		return nil // no way to tell
	}
	if old, err := os.Stat(program); err == nil && !inUse(old) {
		have += old.Size()
	}
	if have < need {
		return fmt.Errorf("на %s не хватит места: нужно %.1f МБ, найдётся %.1f — установленная версия не тронута",
			filepath.Dir(program), float64(need)/(1<<20), float64(have)/(1<<20))
	}
	return nil
}

// inUse reports whether something runs from the program and is going to: this very
// process, or `keenetic-xray menu` in somebody's SSH window. Its space is taken for
// as long as that lives, removed or not. The daemon does not count: the package
// stops it.
func inUse(program os.FileInfo) bool {
	exes, _ := filepath.Glob("/proc/[0-9]*/exe")
	for _, exe := range exes {
		if fi, err := os.Stat(exe); err != nil || !os.SameFile(fi, program) {
			continue
		}
		cmdline, _ := os.ReadFile(filepath.Join(filepath.Dir(exe), "cmdline"))
		if !strings.Contains(string(cmdline), "\x00daemon\x00") {
			return true
		}
	}
	return false
}

// lockedOut reports whether opkg gave way to another one: it has touched nothing,
// and what is missing now is the other's to put there. The same words inside a line
// are about the package's postinst, which cannot install cron from within opkg.
func lockedOut(err error) bool {
	for _, line := range strings.Split(err.Error(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "* opkg_conf_load: Could not lock") {
			return true
		}
	}
	return false
}

// saved is the installed package as it was before opkg, all of it: an opkg that
// fails half-way has removed every file, the init script too, and may have emptied
// its own list of what is installed.
type saved struct {
	program, status savedFile
	others          []savedFile
}

type savedFile struct {
	path string
	mode os.FileMode
	data []byte // nil if it could not be read
}

func save(program, opkgDir string) saved {
	s := saved{program: saveFile(program), status: saveFile(filepath.Join(opkgDir, "status"))}
	paths, _ := filepath.Glob(filepath.Join(opkgDir, "info", "keenetic-xray.*"))
	list, _ := os.ReadFile(filepath.Join(opkgDir, "info", "keenetic-xray.list"))
	for _, line := range strings.Split(string(list), "\n") {
		if p, _, _ := strings.Cut(line, "\t"); p != "" && p != program {
			paths = append(paths, p)
		}
	}
	for _, p := range paths {
		s.others = append(s.others, saveFile(p))
	}
	return s
}

func saveFile(path string) savedFile {
	f := savedFile{path: path}
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		f.mode = fi.Mode().Perm()
		f.data, _ = os.ReadFile(path)
	}
	return f
}

// intact reports whether a package is there, this one or the other: nothing is
// missing, and the program runs.
func (s saved) intact() bool {
	for _, f := range s.others {
		if _, err := os.Stat(f.path); f.data != nil && err != nil {
			return false
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, s.program.path, "version").Run() == nil
}

// putBack undoes a failed opkg. With the package intact opkg had not begun, or was
// through with the files: then only its list can be in need of it.
func (s saved) putBack(logf func(string, ...any)) {
	intact := s.intact()
	var lost []savedFile
	if fi, err := os.Stat(s.status.path); !intact || err != nil || fi.Size() == 0 {
		lost = append(lost, s.status)
	}
	if !intact {
		if s.program.data != nil {
			os.Remove(s.program.path) // what is there of it takes the space of the whole one
		}
		lost = append(append(lost, s.others...), s.program)
	}
	whole := true
	for _, f := range lost {
		if err := f.putBack(); err != nil {
			whole = false
			logf("откат: вернуть %s на место не вышло: %v", f.path, err)
		}
	}
	if !intact && whole {
		logf("откат: вернул на место версию, которая стояла")
	}
}

func (f savedFile) putBack() error {
	if f.data == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	defer os.Remove(tmp) // a no-op once renamed
	if err := os.WriteFile(tmp, f.data, f.mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, f.mode); err != nil { // whatever the umask
		return err
	}
	return os.Rename(tmp, f.path)
}

// ChecksumsURL is the release's checksums.txt, which release.yml extends
// with every .ipk's sha256 (REL-01).
func ChecksumsURL(version string) string {
	v := strings.TrimPrefix(version, "v")
	return fmt.Sprintf("https://github.com/%s/releases/download/v%s/checksums.txt", Repo, v)
}

// firstSummed is the first release whose checksums.txt has the packages in it
// (REL-01). Nothing older can be checked.
const firstSummed = "0.32.42"

// verifyIPK checks the downloaded .ipk, as install.sh does for an install
// (2026-09-27 external review, R-4): against the sum noted while that version
// worked (Marker.SHA256), which needs nothing more from the network, or else
// against the checksums.txt of its release. A mismatch refuses the rollback.
// So does a sum that cannot be had: opkg removes the installed version before
// it unpacks this one, and a package that was cut short on the way leaves the
// router with neither. Only a release from before firstSummed goes in
// unchecked, with a line in the log -- and only when its checksums.txt was read,
// is a list of sums, and has no line for the package (errNoLine), which is what
// "the sums of this release do not cover packages" looks like. Every release
// has the file. One that could not be fetched says nothing of the kind, nor
// does what came in its place (a provider's page, nothing at all): either used
// to count the same, so whoever could spoil that one request had the package
// installed unchecked.
func verifyIPK(ctx context.Context, fetch func(context.Context, string, string) error, m Marker, ipk string, logf func(string, ...any)) error {
	name := path.Base(m.IPKURL)
	want, where := m.SHA256, "суммой, записанной, пока эта версия работала"
	if want == "" {
		where = "checksums.txt релиза v" + m.PrevVersion
		var err error
		if want, err = releaseSum(ctx, fetch, m, ipk+".checksums", name); err != nil {
			if errors.Is(err, errNoLine) && updatecheck.IsVersion(m.PrevVersion) && updatecheck.CompareVersions(m.PrevVersion, firstSummed) < 0 {
				logf("откат: %v — релиз старше v%s, у таких сумм пакетов нет, ставлю без проверки sha256", err, firstSummed)
				return nil
			}
			return fmt.Errorf("%w — без проверки sha256 пакет не ставлю, откат отменён, установленная версия не тронута", err)
		}
	}
	got, err := FileSHA256(ipk)
	if err != nil {
		return fmt.Errorf("sha256 %s: %w", ipk, err)
	}
	if got != want {
		return fmt.Errorf("sha256 скачанного %s не совпадает с %s (%s, ожидался %s) — откат отменён", name, where, got, want)
	}
	logf("откат: sha256 %s совпадает с %s", name, where)
	return nil
}

// errNoLine is releaseSum's error for a checksums.txt that was read and has no
// line for the package.
var errNoLine = errors.New("нет строки пакета")

// releaseSum is name's sha256 in the checksums.txt of the release m goes back
// to, fetched into sumsPath.
func releaseSum(ctx context.Context, fetch func(context.Context, string, string) error, m Marker, sumsPath, name string) (string, error) {
	defer os.Remove(sumsPath)
	url := ChecksumsURL(m.PrevVersion)
	if err := fetch(ctx, url, sumsPath); err != nil {
		return "", fmt.Errorf("%s недоступен (%v)", url, err)
	}
	sums, err := os.ReadFile(sumsPath)
	if err != nil {
		return "", fmt.Errorf("не читается %s (%v)", sumsPath, err)
	}
	want, err := sumIn(string(sums), name)
	switch {
	case err != nil:
		return "", fmt.Errorf("checksums.txt релиза v%s не читается как список сумм (%v)", m.PrevVersion, err)
	case want != "":
		return want, nil
	}
	return "", fmt.Errorf("в checksums.txt релиза v%s нет %s: %w", m.PrevVersion, name, errNoLine)
}

// sumIn is name's hash in sums, "" when sums has no line for it -- and an error
// when sums is not `sha256sum` output or lists the requested file twice.
func sumIn(sums, name string) (string, error) {
	found, lines := "", 0
	for _, line := range strings.Split(sums, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 64 || strings.Trim(strings.ToLower(f[0]), "0123456789abcdef") != "" || strings.TrimPrefix(f[1], "*") == "" {
			return "", fmt.Errorf("строка %d не похожа на сумму sha256", lines+1)
		}
		lines++
		if strings.TrimPrefix(f[1], "*") == name {
			if found != "" {
				return "", fmt.Errorf("повторная запись для %s", name)
			}
			found = strings.ToLower(f[0])
		}
	}
	if lines == 0 {
		return "", errors.New("он пуст")
	}
	return found, nil
}

// PrepareRollback pins the previous package before the updater stops the
// agent. A failed earlier check of checksums.txt gets one bounded retry.
// A cache miss or a full flash leaves the verified network path available.
func PrepareRollback(ctx context.Context, markerPath string, m *Marker) bool {
	return prepareRollback(ctx, markerPath, m, netfetch.Get)
}

func prepareRollback(ctx context.Context, markerPath string, m *Marker, get func(context.Context, string, int64) ([]byte, error)) bool {
	if m.SHA256 == "" && updatecheck.IsVersion(m.PrevVersion) && updatecheck.CompareVersions(m.PrevVersion, firstSummed) >= 0 {
		c, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		if sums, err := get(c, ChecksumsURL(m.PrevVersion), 1<<20); err == nil {
			m.SHA256, _ = sumIn(string(sums), path.Base(m.IPKURL))
		}
	}
	if len(m.SHA256) != 64 || strings.Trim(m.SHA256, "0123456789abcdefABCDEF") != "" {
		return false
	}
	m.SHA256 = strings.ToLower(m.SHA256)
	dir := filepath.Dir(markerPath)
	next := filepath.Join(dir, "watchdog-next.ipk")
	cache := filepath.Join(dir, "watchdog-rollback.ipk")
	if matchesPackage(next, m.SHA256) {
		// The previous cached package remains intact until the atomic rename.
		if os.Rename(next, cache) == nil {
			return true
		}
	}
	// A mismatched cache can never be used by this marker. Leave read
	// errors and special files alone (in particular, don't follow links).
	pruneStaleIPK(cache, m.SHA256)
	return true
}

func pruneStaleIPK(file, want string) {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxIPK {
		return
	}
	if got, err := FileSHA256(file); err == nil && got != want {
		_ = os.Remove(file)
	}
}

func matchesPackage(file, want string) bool {
	if want == "" {
		return false
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxIPK {
		return false
	}
	got, err := FileSHA256(file)
	return err == nil && got == want
}

// FileSHA256 is the sha256 of the file at p, in hex.
func FileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// opkgInstallToFile runs the forced reinstall with opkg's output going to
// logPath, in a session of its own.
//
// Not CombinedOutput -- not a pipe into this process at all (N2,
// 2026-09-27 external review). The package's prerm stops the daemon
// while opkg runs, and an rc.func-era init script did that with
// `killall keenetic-xray`, which also killed the process reading opkg's
// output; opkg's next write then died of SIGPIPE, leaving the package
// half-installed and the daemon stopped. Same fix UPD-01 already made
// for the update path: a real file, not an in-process buffer.
func opkgInstallToFile(ctx context.Context, ipkPath, logPath string) error {
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return fmt.Errorf("opkg log directory: %w", err)
	}
	f, err := os.Create(logPath)
	if err != nil {
		return fmt.Errorf("opening %s: %w", logPath, err)
	}
	cmd := exec.CommandContext(ctx, "opkg", "install", "--force-downgrade", "--force-reinstall", ipkPath)
	cmd.Stdout, cmd.Stderr = f, f
	ownSession(cmd)
	err = cmd.Run()
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("opkg install %s: %w -- last lines of %s:\n%s", ipkPath, err, logPath, tailLines(logPath, 15))
	}
	return nil
}

// tailLines returns the last n lines of path, or "" if it can't be read.
func tailLines(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
