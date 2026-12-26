// Package selfupdate backs the router agent's "update myself" flow with
// a rollback path. Before it re-runs install.sh (which pulls the *latest*
// release .ipk), the agent drops a marker recording the version it's
// leaving and the exact .ipk URL to get back to it. After the swap the
// daemon watches itself come up; if it doesn't, the operator gets one
// loud message with a ready `keenetic-xray internal self-rollback`
// command, and that command reinstalls the marked .ipk.
package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/netfetch"
)

// Repo is the GitHub owner/repo the release .ipk assets live under.
const Repo = "kuzzrus/keenetic-xray-go"

// Marker is what the agent writes before triggering an update, so a
// post-update health check (or a manual rollback) can get back to the
// exact build it left.
type Marker struct {
	PrevVersion string    `json:"prev_version"` // e.g. "0.27.0" (no leading v)
	IPKURL      string    `json:"ipk_url"`
	Arch        string    `json:"arch"` // "aarch64-3.10" | "mipsel-3.4"
	StartedAt   time.Time `json:"started_at"`
}

// WriteMarker saves m atomically (0644 -- it holds no secrets, only a
// public release URL).
func WriteMarker(path string, m Marker) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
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
func IPKURL(version, arch string) string {
	v := strings.TrimPrefix(version, "v")
	return fmt.Sprintf("https://github.com/%s/releases/download/v%s/keenetic-xray_%s-1_%s.ipk", Repo, v, v, arch)
}

// NewMarker builds a Marker for the currently-running version, detecting
// the arch. version is version.Version (may carry a leading "v").
func NewMarker(version string, runOpkg func(args ...string) (string, error)) (Marker, error) {
	arch, err := DetectArch(runOpkg)
	if err != nil {
		return Marker{}, err
	}
	v := strings.TrimPrefix(version, "v")
	return Marker{
		PrevVersion: v,
		IPKURL:      IPKURL(v, arch),
		Arch:        arch,
		StartedAt:   time.Now(),
	}, nil
}

// RollbackOptions carries the seams Rollback needs; all nil-able for the
// real thing.
type RollbackOptions struct {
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
func Rollback(ctx context.Context, markerPath string, o RollbackOptions) error {
	m, ok := ReadMarker(markerPath)
	if !ok {
		return fmt.Errorf("нет маркера обновления (%s) — откатывать не к чему", markerPath)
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

	// Before the fetch, not after it: a download that fails half-way
	// must not leave a partial .ipk behind on the router's flash.
	defer os.Remove(dest)
	logf("откат: качаю %s", m.IPKURL)
	if err := fetch(ctx, m.IPKURL, dest); err != nil {
		return fmt.Errorf("скачивание %s: %w", m.IPKURL, err)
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
	_ = ClearMarker(markerPath)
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

// verifyIPK checks the downloaded .ipk against the checksums.txt of the
// release it came from, as install.sh does for an install (2026-09-27
// external review, R-4). A mismatch refuses the rollback. A checksums.txt
// that can't be fetched, or that has no line for this .ipk (releases
// older than REL-01), is only logged: a rollback is the way back from a
// broken update and must not need more than the .ipk itself.
func verifyIPK(ctx context.Context, fetch func(context.Context, string, string) error, m Marker, ipk string, logf func(string, ...any)) error {
	sumsPath := ipk + ".checksums"
	defer os.Remove(sumsPath)
	url := ChecksumsURL(m.PrevVersion)
	if err := fetch(ctx, url, sumsPath); err != nil {
		logf("откат: %s недоступен (%v) — ставлю без проверки sha256", url, err)
		return nil
	}
	sums, err := os.ReadFile(sumsPath)
	if err != nil {
		logf("откат: не читается %s (%v) — ставлю без проверки sha256", sumsPath, err)
		return nil
	}
	name := path.Base(m.IPKURL)
	want := checksumFor(string(sums), name)
	if want == "" {
		logf("откат: в checksums.txt релиза v%s нет %s — ставлю без проверки sha256", m.PrevVersion, name)
		return nil
	}
	got, err := fileSHA256(ipk)
	if err != nil {
		return fmt.Errorf("sha256 %s: %w", ipk, err)
	}
	if got != want {
		return fmt.Errorf("sha256 скачанного %s не совпадает с checksums.txt релиза v%s (%s, ожидался %s) — откат отменён", name, m.PrevVersion, got, want)
	}
	logf("откат: sha256 %s совпадает с checksums.txt", name)
	return nil
}

// checksumFor finds name's hash in `sha256sum` output ("<hex>  <name>",
// or "<hex> *<name>" in binary mode); "" when it isn't there.
func checksumFor(sums, name string) string {
	for _, line := range strings.Split(sums, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

func fileSHA256(p string) (string, error) {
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
