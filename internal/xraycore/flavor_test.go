package xraycore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

const (
	fullBanner = "Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.4 linux/mipsle)"
	liteBanner = "Xray 26.11.9 (Xray, Penetrates Everything.) lite-676eaf6 (go1.27.4 linux/mipsle)"
)

func TestBuildOf(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{fullBanner, "676eaf6"},
		{liteBanner, "lite-676eaf6"},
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

func TestValidFlavor(t *testing.T) {
	for _, ok := range []string{"", "full", "lite"} {
		if !ValidFlavor(ok) {
			t.Errorf("ValidFlavor(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"Lite", "LITE", "mini", "auto", " lite", "lite "} {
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
	for _, f := range []string{"", FlavorFull, FlavorLite} {
		if got := releaseBase(Options{Flavor: f, BaseURL: "http://fork.example/rel"}); got != "http://fork.example/rel" {
			t.Errorf("flavor %q: an explicit BaseURL must win, got %q", f, got)
		}
	}
	// Two release series next to each other, so a tag listing of xray-core/
	// never offers a lite build as the regular core.
	if !strings.HasSuffix(defaultBaseURL, "/xray-core") || !strings.HasSuffix(defaultLiteBaseURL, "/xray-core-lite") {
		t.Errorf("release series moved: %q / %q", defaultBaseURL, defaultLiteBaseURL)
	}
}

// The build script stamps the marker, the workflow publishes the release
// series, this package reads both back: three places that must agree.
func TestLiteBuild_MatchesScriptAndWorkflow(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "packaging", "xray-core", "build-lite.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `LITE_PREFIX="`+LiteBuildPrefix+`"`) {
		t.Errorf("packaging/xray-core/build-lite.sh must set LITE_PREFIX=%q", LiteBuildPrefix)
	}
	if !strings.Contains(string(script), "core.build=${LITE_PREFIX}") {
		t.Error("packaging/xray-core/build-lite.sh must stamp the version banner through core.build")
	}
	wf, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "xray-core-lite.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wf), "xray-core-lite/") {
		t.Error("the lite workflow must publish to the xray-core-lite/<tag> release series")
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
		if opts.Flavor == FlavorLite {
			return liteBanner, nil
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

func TestEnsure_LiteReplacesAnInstalledFullCore(t *testing.T) {
	dest, src, err := ensureWith(t, fullBanner, Options{Flavor: FlavorLite})
	if err != nil || src != "vendored" {
		t.Fatalf("Ensure = (%q, %v), want (vendored, nil)", src, err)
	}
	if got := content(t, dest); got != "NEW" {
		t.Errorf("core = %q, want the downloaded one", got)
	}
}

func TestEnsure_FullReplacesAnInstalledLiteCore(t *testing.T) {
	dest, src, err := ensureWith(t, liteBanner, Options{Flavor: FlavorFull})
	if err != nil || src != "vendored" {
		t.Fatalf("Ensure = (%q, %v), want (vendored, nil)", src, err)
	}
	if got := content(t, dest); got != "NEW" {
		t.Errorf("core = %q, want the downloaded one", got)
	}
}

func TestEnsure_TheWantedFlavorIsLeftAlone(t *testing.T) {
	for _, tc := range []struct{ banner, flavor string }{
		{liteBanner, FlavorLite},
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

func TestEnsure_NoFlavorAcceptsEitherInstalledCore(t *testing.T) {
	for _, banner := range []string{liteBanner, fullBanner} {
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

func TestEnsure_LiteNeverFallsBackToTheFullOpkgCore(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "xray")
	if err := os.WriteFile(dest, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.NotFoundHandler()) // no lite release for this tag
	t.Cleanup(srv.Close)

	_, err := Ensure(context.Background(), Options{
		Dest: dest, BaseURL: srv.URL, Flavor: FlavorLite,
		smoke:   func(string) error { return nil },
		version: func(string) (string, error) { return fullBanner, nil },
		opkg: func(context.Context) error {
			t.Fatal("opkg (a full 30 MB core) must not stand in for lite")
			return nil
		},
	})
	if err == nil {
		t.Fatal("Ensure should fail when the lite release is missing")
	}
	if !strings.Contains(err.Error(), "lite build") || !strings.Contains(err.Error(), "404") {
		t.Errorf("err = %v, want it to name the lite build and the 404", err)
	}
	if got := content(t, dest); got != "OLD" {
		t.Errorf("the running core was touched: %q", got)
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
	for _, f := range []string{"", FlavorFull, FlavorLite} {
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
