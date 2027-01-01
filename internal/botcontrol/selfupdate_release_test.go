package botcontrol

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/selfupdate"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
)

// withoutCurl leaves nothing on PATH but what the update chain itself needs,
// and makes this program a stand-in that "downloads" an install.sh: one that
// says which release it was told to install. It returns what the stand-in is.
func withoutCurl(t *testing.T) (dir string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh here")
	}
	dir = t.TempDir()
	self := filepath.Join(dir, "keenetic-xray")
	fake := "#!/bin/sh\necho \"asked: $1 $2 $3\"\necho 'echo \"installed release=$KEENETIC_XRAY_RELEASE_TAG unchecked=[${KEENETIC_XRAY_NO_VERIFY:-}]\"' > \"$5\"\n"
	if err := os.WriteFile(self, []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "sleep", "rm", "mkdir"} {
		p, err := exec.LookPath(tool)
		if err != nil || os.Symlink(p, filepath.Join(bin, tool)) != nil {
			t.Skip("cannot build a PATH without curl here:", tool, err)
		}
	}
	t.Setenv("PATH", bin)
	origExe := selfExe
	selfExe = func() (string, error) { return self, nil }
	t.Cleanup(func() { selfExe = origExe })
	return dir
}

// The install.sh that runs as root is the one the release was cut from, and it
// is told to install that release: `main` is where a commit lands with no tag,
// no draft and none of a release's tests.
func TestRouterHandler_SelfUpdate_RunsTheInstallerOfTheLatestRelease(t *testing.T) {
	dir := withoutCurl(t)
	// What the shell that started the daemon was told about its own install
	// is not for the updates that the daemon runs.
	t.Setenv("KEENETIC_XRAY_NO_VERIFY", "1")
	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:        config.Default(),
		LatestRelease: func(context.Context) (string, error) { return "v9.9.9", nil },
		SelfUpdateLog: filepath.Join(dir, "self-update.log"),
		Logf:          func(f string, a ...any) { logged <- fmt.Sprintf(f, a...) },
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-logged:
		for _, want := range []string{
			"install.sh finished",
			"asked: internal fetch https://raw.githubusercontent.com/kuzzrus/keenetic-xray-go/v9.9.9/install.sh",
			"installed release=v9.9.9 unchecked=[]",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("the update did not get to %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "/main/") {
			t.Errorf("something was fetched from main:\n%s", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the update never ended")
	}
}

// Without the name of a release nothing runs, and nothing is left behind that
// would turn the next press away or speak of an update that never began.
func TestRouterHandler_SelfUpdate_NoReleaseNoUpdate(t *testing.T) {
	cases := []struct {
		name   string
		latest func(context.Context) (string, error)
	}{
		{"GitHub does not answer", func(context.Context) (string, error) { return "", errors.New("rate limit") }},
		{"nobody to ask", nil},
		// The tag goes into a URL and a shell command.
		{"not a version", func(context.Context) (string, error) { return "v1.2.3; reboot", nil }},
		{"a branch", func(context.Context) (string, error) { return "main", nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			h := &RouterHandler{
				Config:           config.Default(),
				LatestRelease:    tc.latest,
				SelfUpdateLock:   filepath.Join(dir, "self-update.lock"),
				SelfUpdateMarker: filepath.Join(dir, "self-update.json"),
			}
			_, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate})
			if err == nil || !strings.Contains(err.Error(), "обновление не начато") {
				t.Fatalf("err = %v, want the update refused", err)
			}
			for _, left := range []string{h.SelfUpdateLock, h.SelfUpdateMarker} {
				if _, serr := os.Stat(left); !os.IsNotExist(serr) {
					t.Errorf("%s left behind", filepath.Base(left))
				}
			}
		})
	}
}

// "Update" pressed on a version that has not been seen working -- the update
// to it did not come up -- must not make that version the way back. And an
// installer that then fails before it replaces anything leaves the marker of
// that earlier update as it found it.
func TestRouterHandler_SelfUpdate_KeepsTheWayBack(t *testing.T) {
	for _, tool := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool + " here")
		}
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "self-update.json")
	began := time.Now().Add(-time.Hour).Truncate(time.Second)
	earlier := selfupdate.Marker{PrevVersion: "0.32.1", IPKURL: selfupdate.PackageURL("0.32.1", "mipsel-3.4", true), Arch: "mipsel-3.4", StartedAt: began}
	if err := selfupdate.WriteMarker(marker, earlier); err != nil {
		t.Fatal(err)
	}
	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:           config.Default(),
		InstallURL:       "http://127.0.0.1:1/definitely-not-listening",
		SelfUpdateMarker: marker,
		Logf:             func(f string, a ...any) { logged <- fmt.Sprintf(f, a...) },
	}
	out, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate})
	if err != nil || strings.Contains(out, "точки отката") {
		t.Fatalf("self_update: %q, %v", out, err)
	}
	m, ok := selfupdate.ReadMarker(marker)
	if !ok || m.PrevVersion != "0.32.1" || m.IPKURL != earlier.IPKURL {
		t.Fatalf("the way back is now %+v, want it to stay at 0.32.1 and its unpacked package", m)
	}
	if m.From() != strings.TrimPrefix(version.Version, "v") || !m.StartedAt.After(began) {
		t.Errorf("the marker does not describe this attempt: %+v", m)
	}

	select {
	case got := <-logged:
		if !strings.Contains(got, "install.sh failed") {
			t.Fatalf("the installer was expected to fail: %s", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the update never ended")
	}
	if selfupdate.ProgramStamp(os.Args[0]) == "" {
		return // no telling here whether a program was replaced: the marker stays for the daemon to judge
	}
	m, ok = selfupdate.ReadMarker(marker)
	if !ok || !m.StartedAt.Equal(began) || m.PrevVersion != "0.32.1" {
		t.Errorf("after an installer that replaced nothing the marker is %+v (there: %v), want the earlier update's back", m, ok)
	}
}

// With no earlier marker, an installer that replaced nothing leaves none: a
// restart of the daemon for any other reason would report a reinstall.
func TestRouterHandler_SelfUpdate_AFailedInstallerLeavesNoMarker(t *testing.T) {
	for _, tool := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool + " here")
		}
	}
	if selfupdate.ProgramStamp(os.Args[0]) == "" {
		t.Skip("no telling here whether a program was replaced")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "self-update.json")
	if err := selfupdate.WriteGood(selfupdate.GoodPath(marker), selfupdate.Good{Version: "0.32.1", IPKURL: selfupdate.IPKURL("0.32.1", "aarch64-3.10"), Arch: "aarch64-3.10"}); err != nil {
		t.Fatal(err)
	}
	logged := make(chan string, 1)
	h := &RouterHandler{
		Config:           config.Default(),
		InstallURL:       "http://127.0.0.1:1/definitely-not-listening",
		SelfUpdateMarker: marker,
		Logf:             func(f string, a ...any) { logged <- fmt.Sprintf(f, a...) },
	}
	if _, err := h.Handle(context.Background(), Command{Action: ActionSelfUpdate}); err != nil {
		t.Fatal(err)
	}
	if _, ok := selfupdate.ReadMarker(marker); !ok {
		t.Fatal("no marker while the update runs")
	}
	select {
	case <-logged:
	case <-time.After(20 * time.Second):
		t.Fatal("the update never ended")
	}
	if _, ok := selfupdate.ReadMarker(marker); ok {
		t.Error("the marker of an update that installed nothing is still there")
	}
	if g, ok := selfupdate.ReadGood(selfupdate.GoodPath(marker)); !ok || g.Version != "0.32.1" {
		t.Errorf("the version seen working is gone: %+v", g)
	}
}
