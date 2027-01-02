// Package xraycore makes sure a working xray-core binary is present on
// the router. The .ipk used to declare `Depends: xray-core` and let opkg
// pull it from the Entware feed, but that feed doesn't always carry a
// current xray-core for both router architectures, and its unpacked size
// (~30 MB) is a problem on a small internal-flash /opt. So the default is
// now a size-optimised (UPX-packed) build published from this project's
// own releases, with `opkg install xray-core` kept as the fallback.
//
// A router with 128 MB of RAM (meminfo.Small) gets the same build unpacked, and
// never opkg's. All of a packed program is in RAM for as long as it runs, 22 MB for
// the lite core, and none of that can be given back. Of an unpacked one there is
// what has run lately, and the kernel may drop it; its own are 2 MB when idle. The
// flash compresses the file, so it takes only a third more there than a packed one.
package xraycore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/meminfo"
	"github.com/kuzzrus/keenetic-xray-go/internal/netfetch"
	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
)

// DefaultTag is the pinned XTLS/Xray-core release the vendored builds
// track by default -- the last non-prerelease upstream tag we've built
// and smoke-tested. Keep it in sync with packaging/xray-core/version
// (enforced by a test). A bump reaches every router that has no tag pinned
// on its next `ensure-xray-core` (the .ipk's postinst runs it on every
// update), so the real xray-core/<tag> release must be published BEFORE the
// keenetic-xray release that carries the new value.
const DefaultTag = "v26.12.22"

// PreviousTag is the default before DefaultTag. It stays published (full and
// lite) and offered -- the setup wizard, the bot, --tag= -- for a server or a
// link that the new default does not get along with. A router that takes it is
// pinned to it (config.XrayCoreTag), so later updates leave it there.
const PreviousTag = "v26.11.9"

// PrereleaseTag is a tag newer than DefaultTag -- usually an upstream
// *pre-release* -- that we've also built for the router arches and offer as
// an explicit opt-in (install.sh --xray-core-tag=, `internal
// ensure-xray-core --tag=`, the bot's update_core action). It is never the
// default; a router only runs it if someone asked for it, and the choice is
// persisted in config.XrayCoreTag so a later self-update keeps it. Empty ->
// no such tag is compiled in: the default is upstream's latest release, and the
// bot still offers whatever newer tag is mirrored, live (see
// TelegramBot.livePrereleaseTag).
const PrereleaseTag = ""

// AWGConfirmedTags lists the exact xray-core release tags whose normally-
// published vendored build is known to carry the AmneziaWG patch --
// mirrors .github/workflows/xray-core.yml's own AWG_CONFIRMED_TAGS env
// var, which is what actually decides whether a given tag's build gets
// the patch applied and published to this project's ordinary
// xray-core/<tag> release. A tag not in this list, even if it has its
// own patch staged, is published separately as xray-core-awg-dev/<tag>
// instead -- an explicit opt-in the bot/CLI never install by default.
// Update this alongside that workflow file whenever a tag is promoted
// (see docs/HANDOFF-amneziawg.md and the amneziawg-plan memory file).
var AWGConfirmedTags = []string{"v26.9.9", "v26.9.30", "v26.10.21", "v26.10.31", "v26.11.9", "v26.12.22"}

// SupportsAWG reports whether tag's normally-published vendored build is
// known to carry the AmneziaWG patch (AWG-01). This is a static claim
// about what this project built and published for tag -- not a runtime
// capability probe of whatever binary actually ends up at Ensure's
// Dest, which coreVersionKnownWrong can't make either: the patch
// doesn't change the "Xray X.Y.Z" version string a running binary
// reports, so a patched and a vanilla build of the same tag are
// indistinguishable that way. A binary installed via opkg (Entware's
// own feed, never patched) or swapped in by hand is outside what any
// check in this package can see regardless.
func SupportsAWG(tag string) bool {
	if tag == "" {
		tag = DefaultTag
	}
	for _, t := range AWGConfirmedTags {
		if t == tag {
			return true
		}
	}
	return false
}

const defaultBaseURL = "https://github.com/kuzzrus/keenetic-xray-go/releases/download/xray-core"

// The three published builds of a core tag. Full is the regular vendored build
// and the default. The other two are the same upstream tag and AmneziaWG patch
// cut down by cmd/xray-slim, which on a small router is flash and RAM; both are
// opt-in and published by .github/workflows/xray-core-lite.yml to release
// series of their own. Lite (xray-core-lite/<tag>) keeps everything
// keenetic-xray can ask for and is about two fifths smaller. Superlite
// (xray-core-superlite/<tag>) is less than half of full and runs VLESS over TCP
// and XHTTP only: see config.Profile.SuperliteLacks for what it refuses.
const (
	FlavorFull      = "full"
	FlavorLite      = "lite"
	FlavorSuperlite = "superlite"
)

const (
	defaultLiteBaseURL      = "https://github.com/kuzzrus/keenetic-xray-go/releases/download/xray-core-lite"
	defaultSuperliteBaseURL = "https://github.com/kuzzrus/keenetic-xray-go/releases/download/xray-core-superlite"
)

// How a small build marks itself: packaging/xray-core/build-lite.sh sets xray's
// core.build to "<flavor>-<upstream commit>", which `xray version` prints after
// the codename. Every other build (upstream's, Entware's, our full one) carries
// a bare commit hash or "Custom".
const (
	LiteBuildPrefix      = "lite-"
	SuperliteBuildPrefix = "superlite-"
)

// SuperliteSince is the first tag that has a superlite build.
const SuperliteSince = "v26.12.22"

// ValidFlavor reports whether s is an acceptable Options.Flavor / config
// value: empty (the default), "full", "lite" or "superlite".
func ValidFlavor(s string) bool {
	return s == "" || s == FlavorFull || IsSmall(s)
}

// IsSmall reports whether flavor is one of the cut-down builds.
func IsSmall(flavor string) bool {
	return flavor == FlavorLite || flavor == FlavorSuperlite
}

// NearestFlavor is flavor, or the smallest one that tag ("" = DefaultTag) has a
// build of when it has none of flavor: superlite starts at SuperliteSince.
func NearestFlavor(tag, flavor string) string {
	if flavor == FlavorSuperlite && tag != "" && updatecheck.CompareVersions(tag, SuperliteSince) < 0 {
		return FlavorLite
	}
	return flavor
}

// BuildOf returns the build marker of an `xray version` line --
// "lite-676eaf6" in "Xray 26.11.9 (Xray, Penetrates Everything.) lite-676eaf6
// (go1.27.4 linux/mipsle)" -- or "" when the line has no recognisable shape.
func BuildOf(line string) string {
	if !strings.HasPrefix(line, "Xray ") {
		return ""
	}
	i := strings.Index(line, ") ") // the end of the codename
	if i < 0 {
		return ""
	}
	f := strings.Fields(line[i+2:])
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// FlavorOf says which flavor a running core's `xray version` line belongs to:
// the small one whose prefix its build marker starts with, FlavorFull for any
// other readable line, "" when the line can't be read -- callers must treat ""
// as "don't know", never as full.
func FlavorOf(line string) string {
	b := BuildOf(line)
	switch {
	case b == "":
		return ""
	case strings.HasPrefix(b, LiteBuildPrefix):
		return FlavorLite
	case strings.HasPrefix(b, SuperliteBuildPrefix):
		return FlavorSuperlite
	default:
		return FlavorFull
	}
}

// FirstSuperlite reports whether an `xray version` line is that of the first
// superlite build of v26.12.22, which had no WireGuard inbound. The tag was
// published again with one, and since then the marker ends in a revision
// ("superlite-cb0b20e.2").
func FirstSuperlite(line string) bool {
	return FlavorOf(line) == FlavorSuperlite && !strings.Contains(BuildOf(line), ".")
}

// maxAssetBytes caps the vendored-binary download. The unpacked xray-core
// is ~35 MB; the packed asset is far smaller, but bound it generously
// against a broken or hostile endpoint.
const maxAssetBytes = 80 << 20

// Options configures Ensure. The zero value is usable: it installs the
// default vendored build to /opt/sbin/xray, falling back to opkg.
type Options struct {
	Dest    string // xray binary destination; "" -> /opt/sbin/xray
	Tag     string // "" -> DefaultTag
	Prefer  string // "", "auto": vendored then opkg | "vendored": vendored only | "entware": opkg only
	BaseURL string // "" -> the release series of the flavor
	HTTP    *http.Client

	// Flavor picks the published build of Tag: "" accepts whatever core is
	// installed and installs the full build when it has to fetch one; any
	// other also replaces an installed core of another flavor (see the
	// Flavor* constants). The small ones exist for some tags only -- lite for
	// the AWG-confirmed ones, superlite from SuperliteSince on: for any other
	// tag the fetch fails with the missing release, the running core stays,
	// and nothing falls back to full behind the caller's back.
	Flavor string

	// Smaller are the flavors to go down to, in this order, when the flash has no
	// room for the full one, no core runs here yet and no Flavor was named. As long
	// as there is a smaller one left, a core has to leave 2 MB free. Instead, when
	// set, is told of every step.
	Smaller []string
	Instead func(flavor string, why *FlashTightError)

	// StageDir is where a download is staged when the flash around Dest
	// cannot hold the new core next to the old one: "" -> os.TempDir(), which
	// on a router is a RAM-backed tmpfs.
	StageDir string

	// Force re-installs even when a runnable binary is already at Dest --
	// the "upgrade the core to Tag" path, as opposed to the default
	// "make sure something runs". Still safe: installVendored downloads
	// to a temp file and smoke-tests it there, and only renames over
	// Dest once that passes, so a broken download never replaces a
	// working core. Ignored for the opkg path (opkg decides itself).
	Force bool

	// Accepts, when set, is asked about the downloaded core once it is known to
	// run and before it replaces anything; an error keeps the installed core and
	// comes back as a *ConfigRefusedError. Upstream drops config formats between
	// releases (v26.12.22: the nested outbound settings), and a core that refuses
	// the config the daemon writes takes the tunnel down at its next start -- the
	// caller is the one who knows that config. Not asked on the opkg path.
	Accepts func(bin string) error

	// BeforeRemoval, when set, is called right before the installed core is removed
	// to make room for a new one that can be tried only in its place (an unpacked
	// core on a flash too small for two): the last moment the caller can ask the
	// installed core anything, which Accepts does to compare the two.
	// An error aborts the swap before removing the file.
	BeforeRemoval func() error

	// Test hooks; nil selects the real implementation.
	smoke   func(bin string) error           // "<bin> version" must exit 0
	opkg    func(ctx context.Context) error  // install xray-core through opkg
	version func(bin string) (string, error) // "<bin> version" first line; nil -> Version
	free    func(path string) (int64, error) // free bytes on the filesystem of path; nil -> diskspace.FreeBytes
	inUse   func(path string) bool           // whether a process runs the executable at path; nil -> executableInUse
	lowRAM  func() bool                      // whether the core has to go in unpacked; nil -> meminfo.Small
}

// refreshLimit is how long a better copy of a core that runs may take to download.
// The package update has stopped the daemon by then, so the tunnel is down
// meanwhile. A variable for the tests.
var refreshLimit = 2 * time.Minute

// Ensure guarantees a runnable xray binary at opts.Dest and reports where
// it came from: "existing", "vendored", or "entware". It never removes a
// binary that already runs -- and with opts.Force it still won't, since a
// replacement is only swapped in after it smoke-tests in a temp file.
func Ensure(ctx context.Context, opts Options) (string, error) {
	if !ValidFlavor(opts.Flavor) {
		return "", fmt.Errorf("unknown xray-core flavor %q: want %q, %q or %q", opts.Flavor, FlavorFull, FlavorLite, FlavorSuperlite)
	}
	dest := opts.Dest
	if dest == "" {
		dest = "/opt/sbin/xray"
	}
	smoke := opts.smoke
	if smoke == nil {
		smoke = func(bin string) error { return exec.Command(bin, "version").Run() }
	}
	opkg := opts.opkg
	if opkg == nil {
		opkg = realOpkgInstall
	}

	// Whether a core already runs here: what an upgrade starts from, and what
	// must not be replaced by anything but a verified download.
	running := smoke(dest) == nil
	if running || opts.Flavor != "" {
		opts.Smaller = nil
	}
	opts.Flavor = effectiveFlavor(opts, dest, running)
	lowRAM := meminfo.Small()
	if opts.lowRAM != nil {
		lowRAM = opts.lowRAM()
	}

	if !opts.Force && running {
		// A runnable core is enough on the opkg path (opkg owns its
		// version) and when it's already the wanted vendored tag. Only a
		// vendored-capable install with the *wrong* version falls through
		// to an upgrade -- so a DefaultTag bump reaches a router on its
		// next `ensure-xray-core` (postinst runs it on every agent
		// update) without re-downloading when it's already current.
		want := opts.Tag
		if want == "" {
			want = DefaultTag
		}
		// An explicit flavor is held to the same standard as the tag: an
		// installed core of another flavor is replaced. "" accepts any, but for
		// the first superlite.
		if opts.Prefer == "entware" || (!coreVersionKnownWrong(opts, dest, want) && !coreFlavorKnownWrong(opts, dest)) {
			ctx, cancel := context.WithTimeout(ctx, refreshLimit)
			defer cancel()
			var err error
			switch {
			case opts.Prefer == "entware":
				return "existing", nil
			case isSuperseded(dest): // the right core, but its tag has been published over
				err = fetchCore(ctx, &opts, dest, smoke, lowRAM)
			case lowRAM && isPacked(dest): // the right core in the wrong form
				err = installVendored(ctx, opts, dest, smoke, true)
			default:
				return "existing", nil
			}
			if err == nil {
				return "vendored", nil
			}
			if smoke(dest) != nil { // a tight flash, and no way back: see installTight
				return "", err
			}
			fmt.Fprintf(os.Stderr, "keenetic-xray: xray-core stays as it is (%v)\n", err)
			return "existing", nil
		}
	}

	if opts.Prefer != "entware" {
		err := fetchCore(ctx, &opts, dest, smoke, lowRAM)
		if err == nil {
			return "vendored", nil
		}
		// opkg only has the full core (~30 MB unpacked): asking for a small one
		// and quietly getting that is the opposite of what they are for. And a
		// core that runs is never traded for opkg's on a failed upgrade: a flavor
		// or tag switch that cannot be fetched leaves it alone. A router that is
		// short of flash has no room for opkg's core either, and one that is short
		// of RAM starts it by luck: it asks for 33 MB in one piece.
		var tight *FlashTightError
		if opts.Prefer == "vendored" || IsSmall(opts.Flavor) || running || lowRAM || errors.As(err, &tight) || errors.Is(err, ErrCheckInconclusive) {
			return "", err
		}
		fmt.Fprintf(os.Stderr, "keenetic-xray: vendored xray-core unavailable (%v); trying opkg\n", err)
	}

	if err := opkg(ctx); err != nil {
		return "", fmt.Errorf("installing xray-core via opkg: %w", err)
	}
	if err := smoke(dest); err != nil {
		return "", fmt.Errorf("xray-core installed via opkg but %s still does not run: %w", dest, err)
	}
	return "entware", nil
}

// fetchCore puts a published core in place: opts.Flavor, or the biggest of
// opts.Smaller that there is room for. One that goes in unpacked gives way to a
// packed one where not even the smallest fits, or where the release has none.
func fetchCore(ctx context.Context, opts *Options, dest string, smoke func(string) error, unpacked bool) error {
	for {
		err := installVendored(ctx, *opts, dest, smoke, unpacked)
		var tight *FlashTightError
		errors.As(err, &tight)
		switch {
		case unpacked && (errors.Is(err, errNotPublished) || tight != nil && tight.RAMFull):
			unpacked = false
		case tight == nil || !tight.TooBig:
			return err // done, or nothing that a smaller one would change
		case len(opts.Smaller) > 0:
			opts.Flavor, opts.Smaller = opts.Smaller[0], opts.Smaller[1:]
			if opts.Instead != nil {
				opts.Instead(opts.Flavor, tight)
			}
		case unpacked:
			unpacked = false
		default:
			return err
		}
	}
}

// coreVersionKnownWrong reports whether the core at dest reports a
// version that is *definitely* not the one tag names ("vX.Y.Z"). A
// version that can't be read or parsed is left alone (returns false) --
// smoke already proved it runs, and a reinstall shouldn't be gambled on
// an unreadable `xray version`.
func coreVersionKnownWrong(opts Options, dest, tag string) bool {
	vf := opts.version
	if vf == nil {
		vf = Version
	}
	line, err := vf(dest)
	if err != nil {
		return false
	}
	f := strings.Fields(line) // "Xray 26.3.27 (Xray, ...)" -> ["Xray","26.3.27",...]
	return len(f) >= 2 && f[1] != strings.TrimPrefix(tag, "v")
}

// releaseBase is where the assets of opts.Tag are published: an explicit
// BaseURL (a fork, a test) wins for every flavor; otherwise each has its own
// release series.
func releaseBase(opts Options) string {
	switch {
	case opts.BaseURL != "":
		return opts.BaseURL
	case opts.Flavor == FlavorLite:
		return defaultLiteBaseURL
	case opts.Flavor == FlavorSuperlite:
		return defaultSuperliteBaseURL
	default:
		return defaultBaseURL
	}
}

// effectiveFlavor is the flavor to fetch and hold the core to. An explicit
// Flavor wins; with none, a small core that already runs stays small --
// clearing the preference (`--flavor=auto`) must not turn the next tag bump
// into a quiet swap for the full build -- and anything else is the default,
// full.
func effectiveFlavor(opts Options, dest string, running bool) string {
	if opts.Flavor != "" || !running {
		return opts.Flavor
	}
	vf := opts.version
	if vf == nil {
		vf = Version
	}
	if line, err := vf(dest); err == nil {
		if f := FlavorOf(line); IsSmall(f) {
			return NearestFlavor(opts.Tag, f)
		}
	}
	return opts.Flavor
}

// coreFlavorKnownWrong reports whether the core at dest is *definitely* not what
// opts.Flavor stands for: another flavor, or the superlite build that has been
// published anew since. No flavor wanted, an unreadable version line or one in a
// shape we don't know all answer false -- like coreVersionKnownWrong, a
// reinstall is never gambled on a guess.
func coreFlavorKnownWrong(opts Options, dest string) bool {
	if opts.Flavor == "" {
		return false
	}
	vf := opts.version
	if vf == nil {
		vf = Version
	}
	line, err := vf(dest)
	if err != nil {
		return false
	}
	got := FlavorOf(line)
	return got != "" && got != opts.Flavor || FirstSuperlite(line)
}

// Version runs `<binary> version` and returns its first line, e.g.
// "Xray 26.3.27 (Xray, Penetrates Everything.) ...". Shared by
// `keenetic-xray status`/`doctor` and the bot's status command so they
// report the core version the same way.
func Version(binary string) (string, error) {
	out, err := exec.Command(binary, "version").Output()
	if err != nil {
		return "", err
	}
	first := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	if first == "" {
		return "", fmt.Errorf("%s version printed nothing", binary)
	}
	return first, nil
}

func realOpkgInstall(ctx context.Context) error {
	if _, err := exec.LookPath("opkg"); err != nil {
		return fmt.Errorf("opkg not found: %w", err)
	}
	// `opkg update` first, best-effort -- same reasoning as
	// internal/addons' own opkgInstall helper: a stale/empty local
	// package index makes `opkg install <name>` fail as "not found" even
	// when the package genuinely exists in the feed.
	_ = exec.CommandContext(ctx, "opkg", "update").Run()
	c := exec.CommandContext(ctx, "opkg", "install", "xray-core")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

// asset is a published core, opened for download.
type asset struct {
	name     string // of the core, without the .gz
	base     string // the release series it is from
	url, sum string // of what is downloaded
	unpacked bool   // the program as it was built, gzipped for the way here
	resp     *http.Response
}

// errNotPublished says that a release does not have the file asked for.
var errNotPublished = errors.New("not published")

// installVendored puts the published build of opts.Tag and opts.Flavor in place,
// packed or unpacked.
func installVendored(ctx context.Context, opts Options, dest string, smoke func(string) error, unpacked bool) error {
	tag := opts.Tag
	if tag == "" {
		tag = DefaultTag
	}
	base := releaseBase(opts)
	hc := opts.HTTP
	if hc == nil {
		hc = netfetch.Client(4 * time.Minute)
	}

	// The flavors share the asset name; they differ in the release.
	name := fmt.Sprintf("xray-%s-linux-%s", tag, runtime.GOARCH)
	url := fmt.Sprintf("%s/%s/%s", strings.TrimRight(base, "/"), tag, name)
	ext := ""
	if unpacked {
		ext = ".gz"
	}

	wantSum, err := fetchExpectedSum(ctx, hc, url+".sha256", name+ext)
	if err != nil {
		switch opts.Flavor {
		case FlavorLite:
			return fmt.Errorf("checksum for the lite build %s (published only for AmneziaWG-confirmed tags): %w", name, err)
		case FlavorSuperlite:
			return fmt.Errorf("checksum for the superlite build %s (published from %s on): %w", name, SuperliteSince, err)
		}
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
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	removeStaleDownloads(dest)

	// Open the download before deciding where to put it: its size decides
	// whether the flash around dest can hold the new core NEXT TO the old one,
	// which the rename-over below needs. When it cannot (a router with ~22 MB
	// of flash), the download is staged in RAM instead -- see installTight.
	a := &asset{name: name, base: base, url: url + ext, sum: wantSum, unpacked: unpacked}
	if a.resp, err = openAsset(ctx, hc, a.url); err != nil {
		return err
	}
	defer a.resp.Body.Close()

	need := a.onFlash(diskspace.Compresses(dir))
	if free, ferr := freeBytes(opts, dir, need+flashHeadroom); ferr == nil && free < need+flashHeadroom {
		return installTight(ctx, opts, dest, a, need, free, smoke)
	}

	tmpFile, err := os.CreateTemp(dir, filepath.Base(dest)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	_ = tmpFile.Close()  // saveVerified reopens it -- CreateTemp only reserves the unique name
	defer os.Remove(tmp) // no-op once the rename below succeeds; covers every early return below in one place

	if err := saveVerified(a, tmp, a.unpacked); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := checkCore(opts, a, tmp, smoke, " (the build may be incompatible with this router)"); err != nil {
		return err
	}
	// Out of time: the check above may not have really run, and the caller has
	// none left to restart xray onto a new core. Keep the one that is there.
	if err := ctx.Err(); err != nil {
		if _, serr := os.Stat(dest); serr == nil {
			return fmt.Errorf("ran out of time before replacing the core, the installed one stays: %w", err)
		}
	}
	return atomicfile.Replace(tmp, dest)
}

// staleDownload is how long a download next to the core can be somebody's: the
// callers of Ensure give it five or six minutes.
const staleDownload = 15 * time.Minute

// removeStaleDownloads deletes what is left next to dest of a download that was
// killed -- a Ctrl-C in the setup wizard, its time limit, a power cut. Each is up
// to 11 MB of flash that nothing else would ever free.
func removeStaleDownloads(dest string) {
	left, _ := filepath.Glob(dest + ".*.tmp")
	for _, path := range left {
		if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) > staleDownload {
			_ = os.Remove(path)
		}
	}
}

// checkCore tries the new core at path: that it runs, that it is the build asked
// for and that it takes this router's config. hint is what else to say of one that
// does not run.
func checkCore(opts Options, a *asset, path string, smoke func(string) error, hint string) error {
	if err := smoke(path); err != nil {
		if killed(err) {
			_, free, _ := meminfo.Read()
			return &NoMemoryError{Core: a.name, Free: free, Err: err}
		}
		return fmt.Errorf("%s downloaded and verified but does not run%s: %w", a.name, hint, err)
	}
	if err := checkFlavor(opts, a.name, a.base, path); err != nil {
		return err
	}
	return checkAccepts(opts, a.name, path)
}

// checkFlavor refuses a download that is another flavor than asked for. They all
// share the asset name, so a wrong release (a fork's BaseURL, a mis-upload)
// would install the other build under this flavor's name and be re-fetched on
// every run. A banner that cannot be read is not held against it, as everywhere
// else here.
func checkFlavor(opts Options, name, base, path string) error {
	if opts.Flavor == "" {
		return nil
	}
	vf := opts.version
	if vf == nil {
		vf = Version
	}
	line, err := vf(path)
	if err != nil {
		return nil
	}
	if got := FlavorOf(line); got != "" && got != opts.Flavor {
		return fmt.Errorf("%s from %s is the %s build, not the %s one asked for", name, base, got, opts.Flavor)
	}
	return nil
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
	return "", fmt.Errorf("no checksum for %q in %s: %w", want, url, errNotPublished)
}

// openAsset starts the GET of a release asset. The caller owns resp.Body.
func openAsset(ctx context.Context, hc *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("downloading %s: status %s", url, resp.Status)
	}
	return resp, nil
}

// saveVerified writes an opened asset to dest, gunzipped if asked to, bounded by
// maxAssetBytes, and checks its sha256 -- of what came, not of what was written.
func saveVerified(a *asset, dest string, gunzip bool) error {
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := copyCore(f, io.TeeReader(io.LimitReader(a.resp.Body, maxAssetBytes+1), h), gunzip)
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("writing %s: %w", dest, copyErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if n > maxAssetBytes {
		return fmt.Errorf("%s exceeds the %d byte limit", a.url, maxAssetBytes)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.sum {
		return fmt.Errorf("%s checksum mismatch: got %s, want %s", a.url, got, a.sum)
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
