package xraycore

import (
	"cmp"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// What each flavor of the default core prints.
var (
	fullBanner           = bannerOf(DefaultTag, "676eaf6")
	liteBanner           = bannerOf(DefaultTag, "lite-676eaf6")
	superliteBanner      = bannerOf(DefaultTag, "superlite-676eaf6.2")
	firstSuperliteBanner = bannerOf(DefaultTag, "superlite-676eaf6")
)

func bannerOf(tag, build string) string {
	return "Xray " + strings.TrimPrefix(tag, "v") + " (Xray, Penetrates Everything.) " + build + " (go1.27.4 linux/mipsle)"
}

func TestBuildOf(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{fullBanner, "676eaf6"},
		{liteBanner, "lite-676eaf6"},
		{superliteBanner, "superlite-676eaf6.2"},
		{"Xray 26.3.27 (Xray, Penetrates Everything.) Custom (go1.24.0 linux/arm64)", "Custom"},
		{"Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6-dirty (go1.27.4 linux/arm64)", "676eaf6-dirty"},
		{"", ""},
		{"Xray", ""},
		{"Xray 26.11.9", ""},
		{"Xray 26.11.9 (Xray, Penetrates Everything.) ", ""},
		{"V2Ray 5.0.0 (V2Fly) lite-abc (go1.20 linux/arm64)", ""}, // not an Xray banner
		{"some error text", ""},
	} {
		if got := BuildOf(tc.line); got != tc.want {
			t.Errorf("BuildOf(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestFlavorOf(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{liteBanner, FlavorLite},
		{superliteBanner, FlavorSuperlite}, // ends in the other one's prefix
		{firstSuperliteBanner, FlavorSuperlite},
		{fullBanner, FlavorFull},
		{"Xray 26.3.27 (Xray, Penetrates Everything.) Custom (go1.24.0 linux/arm64)", FlavorFull},
		// "lite" has to be a prefix of the marker, not a word somewhere in the line
		{"Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.4 lite/mipsle)", FlavorFull},
		{"Xray 26.11.9 (Xray, Penetrates Everything.) elite-676eaf6 (go1.27.4 linux/mipsle)", FlavorFull},
		// unreadable stays unknown: it must never be taken for full
		{"", ""},
		{"garbage", ""},
	} {
		if got := FlavorOf(tc.line); got != tc.want {
			t.Errorf("FlavorOf(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestFirstSuperlite(t *testing.T) {
	for line, want := range map[string]bool{
		firstSuperliteBanner: true,
		superliteBanner:      false,
		liteBanner:           false,
		fullBanner:           false,
		"":                   false,
		"garbage":            false,
	} {
		if got := FirstSuperlite(line); got != want {
			t.Errorf("FirstSuperlite(%q) = %v, want %v", line, got, want)
		}
	}
}

func TestValidFlavor(t *testing.T) {
	for _, ok := range []string{"", "full", "lite", "superlite"} {
		if !ValidFlavor(ok) {
			t.Errorf("ValidFlavor(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"Lite", "LITE", "mini", "auto", " lite", "lite ", "super", "super-lite"} {
		if ValidFlavor(bad) {
			t.Errorf("ValidFlavor(%q) = true, want false", bad)
		}
	}
}

func TestReleaseBase(t *testing.T) {
	if got := releaseBase(Options{}); got != defaultBaseURL {
		t.Errorf("full: %q, want %q", got, defaultBaseURL)
	}
	if got := releaseBase(Options{Flavor: FlavorFull}); got != defaultBaseURL {
		t.Errorf("explicit full: %q, want %q", got, defaultBaseURL)
	}
	if got := releaseBase(Options{Flavor: FlavorLite}); got != defaultLiteBaseURL {
		t.Errorf("lite: %q, want %q", got, defaultLiteBaseURL)
	}
	if got := releaseBase(Options{Flavor: FlavorSuperlite}); got != defaultSuperliteBaseURL {
		t.Errorf("superlite: %q, want %q", got, defaultSuperliteBaseURL)
	}
	for _, f := range []string{"", FlavorFull, FlavorLite, FlavorSuperlite} {
		if got := releaseBase(Options{Flavor: f, BaseURL: "http://fork.example/rel"}); got != "http://fork.example/rel" {
			t.Errorf("flavor %q: an explicit BaseURL must win, got %q", f, got)
		}
	}
	// Release series next to each other, so a tag listing of xray-core/ never
	// offers a small build as the regular core.
	for base, series := range map[string]string{
		defaultBaseURL: "/xray-core", defaultLiteBaseURL: "/xray-core-lite", defaultSuperliteBaseURL: "/xray-core-superlite",
	} {
		if !strings.HasSuffix(base, series) {
			t.Errorf("release series moved: %q, want one ending in %q", base, series)
		}
	}
}

// The build script stamps the marker, the workflow publishes the release
// series, this package reads both back: three places that must agree.
func TestSmallBuilds_MatchScriptAndWorkflow(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "packaging", "xray-core", "build-lite.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nLITE_PREFIX=\"" + LiteBuildPrefix + "\"\n",
		"\nSUPERLITE_PREFIX=\"" + SuperliteBuildPrefix + "\"\n",
		"\t" + FlavorLite + ") echo \"$LITE_PREFIX$commit\" ;;\n",
		// without the revision it would pass for the first build, and be fetched
		// again on every update: FirstSuperlite
		"\t" + FlavorSuperlite + ") echo \"$SUPERLITE_PREFIX$commit.$SUPERLITE_REVISION\" ;;\n",
		"core.build=${mark}",
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("packaging/xray-core/build-lite.sh must contain %q: it is how a build tells its flavor", want)
		}
	}
	wf, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "xray-core-lite.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"flavor: [" + FlavorLite + ", " + FlavorSuperlite + "]",
		"publish " + FlavorLite + " \"xray-core-lite/$VER\"",
		"publish " + FlavorSuperlite + " \"xray-core-superlite/$VER\"",
	} {
		if !strings.Contains(string(wf), want) {
			t.Errorf("the lite workflow must contain %q: it is where this package looks for the builds", want)
		}
	}
}

func TestNearestFlavor(t *testing.T) {
	for _, tc := range []struct{ tag, flavor, want string }{
		{"", FlavorSuperlite, FlavorSuperlite},
		{DefaultTag, FlavorSuperlite, FlavorSuperlite},
		{SuperliteSince, FlavorSuperlite, FlavorSuperlite},
		{"v27.1.1", FlavorSuperlite, FlavorSuperlite},
		{PreviousTag, FlavorSuperlite, FlavorLite},
		{PreviousTag, FlavorLite, FlavorLite},
		{PreviousTag, FlavorFull, FlavorFull},
		{PreviousTag, "", ""},
	} {
		if got := NearestFlavor(tc.tag, tc.flavor); got != tc.want {
			t.Errorf("NearestFlavor(%q, %q) = %q, want %q", tc.tag, tc.flavor, got, tc.want)
		}
	}
}

// ---- Ensure with flavors ---------------------------------------------------

// ensureWith runs Ensure over a dest that already holds an installed core
// whose `xray version` says banner, with a fake release serving "NEW".
func ensureWith(t *testing.T, banner string, opts Options) (dest, src string, err error) {
	t.Helper()
	dest = filepath.Join(t.TempDir(), "xray")
	if werr := os.WriteFile(dest, []byte("OLD"), 0o755); werr != nil {
		t.Fatal(werr)
	}
	base, _ := fakeRelease(t, DefaultTag, "NEW")
	opts.Dest = dest
	opts.BaseURL = base
	opts.smoke = func(string) error { return nil }
	// the installed core says banner; the downloaded one (any other path) is
	// the build that was asked for
	opts.version = func(p string) (string, error) {
		if p == dest {
			return banner, nil
		}
		switch cmp.Or(opts.Flavor, FlavorOf(banner)) {
		case FlavorLite:
			return liteBanner, nil
		case FlavorSuperlite:
			return superliteBanner, nil
		}
		return fullBanner, nil
	}
	if opts.opkg == nil {
		opts.opkg = func(context.Context) error { t.Fatal("opkg must not be called"); return nil }
	}
	src, err = Ensure(context.Background(), opts)
	return dest, src, err
}

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEnsure_RejectsAnUnknownFlavor(t *testing.T) {
	_, err := Ensure(context.Background(), Options{Dest: filepath.Join(t.TempDir(), "xray"), Flavor: "mini"})
	if err == nil || !strings.Contains(err.Error(), `"mini"`) {
		t.Errorf("err = %v, want one naming the bad flavor", err)
	}
}

func TestEnsure_AnotherFlavorIsReplaced(t *testing.T) {
	for _, tc := range []struct{ banner, flavor string }{
		{fullBanner, FlavorLite},
		{fullBanner, FlavorSuperlite},
		{liteBanner, FlavorFull},
		{liteBanner, FlavorSuperlite},
		{superliteBanner, FlavorFull},
		{superliteBanner, FlavorLite},
	} {
		dest, src, err := ensureWith(t, tc.banner, Options{Flavor: tc.flavor})
		if err != nil || src != "vendored" {
			t.Errorf("%s core, %s wanted: Ensure = (%q, %v), want (vendored, nil)", FlavorOf(tc.banner), tc.flavor, src, err)
			continue
		}
		if got := content(t, dest); got != "NEW" {
			t.Errorf("%s core, %s wanted: core = %q, want the downloaded one", FlavorOf(tc.banner), tc.flavor, got)
		}
	}
}

func TestEnsure_TheWantedFlavorIsLeftAlone(t *testing.T) {
	for _, tc := range []struct{ banner, flavor string }{
		{liteBanner, FlavorLite},
		{superliteBanner, FlavorSuperlite},
		{fullBanner, FlavorFull},
	} {
		dest, src, err := ensureWith(t, tc.banner, Options{Flavor: tc.flavor})
		if err != nil || src != "existing" {
			t.Errorf("%s core, %s wanted: Ensure = (%q, %v), want (existing, nil)", FlavorOf(tc.banner), tc.flavor, src, err)
		}
		if got := content(t, dest); got != "OLD" {
			t.Errorf("%s core rewritten: %q", tc.flavor, got)
		}
	}
}

// The first superlite build has the version and the flavor that are wanted, but
// was published again because of what it lacked. Whoever asked for superlite, or
// just runs it, gets the build there is now.
func TestEnsure_TheFirstSuperliteIsReplaced(t *testing.T) {
	for _, flavor := range []string{FlavorSuperlite, ""} {
		dest, src, err := ensureWith(t, firstSuperliteBanner, Options{Flavor: flavor})
		if err != nil || src != "vendored" {
			t.Errorf("flavor %q: Ensure = (%q, %v), want (vendored, nil)", flavor, src, err)
			continue
		}
		if got := content(t, dest); got != "NEW" {
			t.Errorf("flavor %q: core = %q, want the downloaded one", flavor, got)
		}
	}
}

func TestEnsure_NoFlavorAcceptsAnyInstalledCore(t *testing.T) {
	for _, banner := range []string{liteBanner, superliteBanner, fullBanner} {
		dest, src, err := ensureWith(t, banner, Options{})
		if err != nil || src != "existing" {
			t.Errorf("%q: Ensure = (%q, %v), want (existing, nil)", banner, src, err)
		}
		if got := content(t, dest); got != "OLD" {
			t.Errorf("%q: core rewritten: %q", banner, got)
		}
	}
}

func TestEnsure_AnUnreadableVersionIsNeverGuessedWrong(t *testing.T) {
	for _, banner := range []string{"", "garbage", "Xray"} {
		_, src, err := ensureWith(t, banner, Options{Flavor: FlavorLite})
		if err != nil || src != "existing" {
			t.Errorf("version line %q: Ensure = (%q, %v), want (existing, nil)", banner, src, err)
		}
	}
}

func TestEnsure_ATagMismatchStillWinsOverASameFlavorCore(t *testing.T) {
	old := "Xray 1.2.3 (Xray, Penetrates Everything.) lite-abcdef0 (go1.27.4 linux/mipsle)"
	dest, src, err := ensureWith(t, old, Options{Flavor: FlavorLite})
	if err != nil || src != "vendored" {
		t.Fatalf("Ensure = (%q, %v), want (vendored, nil)", src, err)
	}
	if got := content(t, dest); got != "NEW" {
		t.Errorf("core = %q, want the downloaded one", got)
	}
}

func TestEnsure_PreferEntwareIgnoresTheFlavor(t *testing.T) {
	_, src, err := ensureWith(t, fullBanner, Options{Flavor: FlavorLite, Prefer: "entware"})
	if err != nil || src != "existing" {
		t.Errorf("Ensure = (%q, %v), want (existing, nil): opkg owns that core", src, err)
	}
}

func TestEnsure_ASmallCoreNeverFallsBackToTheFullOpkgCore(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler()) // no such release for this tag
	t.Cleanup(srv.Close)
	for _, flavor := range []string{FlavorLite, FlavorSuperlite} {
		for _, installed := range []bool{true, false} {
			dest := filepath.Join(t.TempDir(), "xray")
			if installed {
				if err := os.WriteFile(dest, []byte("OLD"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Ensure(context.Background(), Options{
				Dest: dest, BaseURL: srv.URL, Flavor: flavor,
				smoke: func(p string) error {
					_, err := os.Stat(p)
					return err
				},
				version: func(string) (string, error) { return fullBanner, nil },
				opkg: func(context.Context) error {
					t.Fatalf("opkg (a full 30 MB core) must not stand in for %s", flavor)
					return nil
				},
			})
			if err == nil {
				t.Fatalf("%s: Ensure should fail when the release is missing", flavor)
			}
			if !strings.Contains(err.Error(), "the "+flavor+" build") || !strings.Contains(err.Error(), "404") {
				t.Errorf("%s: err = %v, want it to name the build and the 404", flavor, err)
			}
			if installed {
				if got := content(t, dest); got != "OLD" {
					t.Errorf("%s: the running core was touched: %q", flavor, got)
				}
			}
		}
	}
}

func TestEnsure_FullFetchFailureStillFallsBackToOpkg(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "xray") // nothing installed
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	opkgCalled := false
	installed := false
	src, err := Ensure(context.Background(), Options{
		Dest: dest, BaseURL: srv.URL,
		smoke: func(string) error {
			if installed {
				return nil
			}
			return os.ErrNotExist
		},
		opkg: func(context.Context) error { opkgCalled, installed = true, true; return nil },
	})
	if err != nil || src != "entware" || !opkgCalled {
		t.Errorf("Ensure = (%q, %v), opkg called %v, want (entware, nil, true): the fallback is unchanged for full", src, err, opkgCalled)
	}
}

// internal/config can't import this package (an import cycle), so it spells the
// flavor names out itself; this keeps the two spellings from drifting.
func TestFlavorNames_AgreeWithConfig(t *testing.T) {
	for _, f := range []string{"", FlavorFull, FlavorLite, FlavorSuperlite} {
		if !config.ValidXrayCoreFlavor(f) {
			t.Errorf("config rejects the flavor %q that xraycore accepts", f)
		}
		if !ValidFlavor(f) {
			t.Errorf("xraycore rejects its own flavor %q", f)
		}
	}
	for _, bad := range []string{"Lite", "mini", "auto", "lite "} {
		if config.ValidXrayCoreFlavor(bad) != ValidFlavor(bad) {
			t.Errorf("config and xraycore disagree about %q", bad)
		}
	}
}

func TestEffectiveFlavor(t *testing.T) {
	ver := func(line string) func(string) (string, error) {
		return func(string) (string, error) { return line, nil }
	}
	for _, tc := range []struct {
		name    string
		opts    Options
		running bool
		want    string
	}{
		{"explicit wins over an installed lite", Options{Flavor: FlavorFull, version: ver(liteBanner)}, true, FlavorFull},
		{"explicit lite", Options{Flavor: FlavorLite, version: ver(fullBanner)}, true, FlavorLite},
		{"none, lite installed: stays lite", Options{version: ver(liteBanner)}, true, FlavorLite},
		{"none, superlite installed: stays superlite", Options{version: ver(superliteBanner)}, true, FlavorSuperlite},
		{"none, superlite installed, a tag without it: the smallest there is", Options{Tag: PreviousTag, version: ver(superliteBanner)}, true, FlavorLite},
		{"none, full installed: the default", Options{version: ver(fullBanner)}, true, ""},
		{"none, nothing running: the default", Options{version: ver(liteBanner)}, false, ""},
		{"none, version unreadable: the default", Options{version: func(string) (string, error) { return "", os.ErrNotExist }}, true, ""},
	} {
		if got := effectiveFlavor(tc.opts, "x", tc.running); got != tc.want {
			t.Errorf("%s: effectiveFlavor = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Clearing the preference (`--flavor=auto`) must not turn a tag bump into a
// swap for the full build.
func TestEnsure_NoFlavorKeepsAnInstalledLiteCoreAcrossATagBump(t *testing.T) {
	old := "Xray 1.2.3 (Xray, Penetrates Everything.) lite-abcdef0 (go1.27.4 linux/mipsle)"
	dest := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(dest, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	base, _ := fakeRelease(t, DefaultTag, "NEW")
	_, err := Ensure(context.Background(), Options{
		Dest: dest, BaseURL: base,
		smoke: func(string) error { return nil },
		version: func(p string) (string, error) {
			if p == dest {
				return old, nil
			}
			return fullBanner, nil // the release serves a FULL build: wrong for a lite router
		},
		opkg: func(context.Context) error { t.Fatal("opkg must not be called"); return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "full build") {
		t.Fatalf("err = %v, want the full download refused for a lite router", err)
	}
	if got := content(t, dest); got != "OLD" {
		t.Errorf("core = %q, want the lite core untouched", got)
	}
}

func TestEnsure_ADownloadOfTheWrongFlavorIsRefused(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "xray")
	base, _ := fakeRelease(t, DefaultTag, "NEW")
	_, err := Ensure(context.Background(), Options{
		Dest: dest, BaseURL: base, Flavor: FlavorLite, Prefer: "vendored",
		smoke:   func(string) error { return nil },
		version: func(string) (string, error) { return fullBanner, nil }, // the "lite" asset is a full build
	})
	if err == nil || !strings.Contains(err.Error(), "not the lite one") {
		t.Fatalf("err = %v, want the wrong build named", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Errorf("the wrong build was installed anyway (stat err %v)", statErr)
	}
}

// A core that runs is never traded for opkg's after a failed switch.
func TestEnsure_AFailedSwitchOfARunningCoreDoesNotFallBackToOpkg(t *testing.T) {
	for _, flavor := range []string{"", FlavorFull} {
		dest := filepath.Join(t.TempDir(), "xray")
		if err := os.WriteFile(dest, []byte("OLD"), 0o755); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.NotFoundHandler())
		_, err := Ensure(context.Background(), Options{
			Dest: dest, BaseURL: srv.URL, Flavor: flavor,
			smoke: func(string) error { return nil },
			version: func(string) (string, error) {
				return "Xray 1.2.3 (Xray, Penetrates Everything.) 676eaf6 (go1.27.4 linux/mipsle)", nil
			}, // wrong tag: an upgrade is due
			opkg: func(context.Context) error { t.Fatal("opkg must not replace a running core"); return nil },
		})
		srv.Close()
		if err == nil {
			t.Errorf("flavor %q: Ensure should report the failed upgrade", flavor)
		}
		if got := content(t, dest); got != "OLD" {
			t.Errorf("flavor %q: core = %q, want it untouched", flavor, got)
		}
	}
}
