package failover

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// fakeCores stands in for `xray run -test`: which core refuses which server.
// asked records every question as "core server".
type fakeCores struct {
	refuses map[string][]string
	asked   []string
	last    []byte
}

func (f *fakeCores) install(t *testing.T) {
	t.Helper()
	orig := validateCore
	t.Cleanup(func() { validateCore = orig })
	validateCore = func(_ context.Context, bin string, data []byte, _ []string) error {
		var cfg struct {
			Outbounds []struct{ Settings struct{ Address string } }
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("not a config: %v", err)
		}
		f.last = data
		server := cfg.Outbounds[0].Settings.Address
		f.asked = append(f.asked, bin+" "+server)
		if slices.Contains(f.refuses[bin], server) {
			return &xrayctl.ConfigRejection{Err: errors.New("no such feature")}
		}
		return nil
	}
}

func twoSlots() *config.Config {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{UUID: "a", Address: "one.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "one"},
		{UUID: "b", Address: "two.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "two"},
		{UUID: "c", Address: "pool.invalid", Port: 443, Network: "tcp", Security: "none", Encryption: "none", Remark: "pool"},
	}
	cfg.PrimaryIndex, cfg.BackupIndex = 0, 1
	return cfg
}

// The config that a new core is asked about is the one it will be started with, a
// small router's buffers included.
func TestCoreAccepts_OnASmallRouter(t *testing.T) {
	orig := smallRAM
	defer func() { smallRAM = orig }()
	cfg := twoSlots()
	cfg.Profiles[0].Network, cfg.Profiles[0].Path = "xhttp", "/x"
	cfg.BackupIndex = 0
	for _, small := range []bool{true, false} {
		smallRAM = func() bool { return small }
		cores := &fakeCores{}
		cores.install(t)
		if err := CoreAccepts(context.Background(), cfg, "old").Accepts("new"); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(cores.last), "MaxReceiveBufferPerStream"); got != small {
			t.Errorf("small = %v: the buffers are bounded: %v", small, got)
		}
	}
}

func TestCoreAccepts(t *testing.T) {
	single := twoSlots()
	single.BackupIndex = 0
	for _, c := range []struct {
		name    string
		cfg     *config.Config
		refuses map[string][]string
		asked   []string
		wantErr string // "" = accepted
	}{
		{"accepted: the installed core is not even run", twoSlots(), nil, []string{"new one.invalid", "new two.invalid"}, ""},
		{"one server for both slots is asked once", single, nil, []string{"new one.invalid"}, ""},
		{"no profiles, nothing to ask", config.Default(), nil, nil, ""},
		{"only the new core refuses the primary", twoSlots(), map[string][]string{"new": {"one.invalid"}},
			[]string{"new one.invalid", "old one.invalid"}, `profile "one": no such feature`},
		{"only the new core refuses the backup", twoSlots(), map[string][]string{"new": {"two.invalid"}},
			[]string{"new one.invalid", "new two.invalid", "old two.invalid"}, `profile "two": no such feature`},
		{"a profile no core takes does not count", twoSlots(), map[string][]string{"new": {"one.invalid"}, "old": {"one.invalid"}},
			[]string{"new one.invalid", "old one.invalid", "new two.invalid"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeCores{refuses: c.refuses}
			f.install(t)
			err := CoreAccepts(context.Background(), c.cfg, "old").Accepts("new")
			if got := errText(err); got != c.wantErr {
				t.Errorf("error = %q, want %q", got, c.wantErr)
			}
			if !slices.Equal(f.asked, c.asked) {
				t.Errorf("asked %q, want %q", f.asked, c.asked)
			}
		})
	}
}

// On a flash too small for two cores the installed one is gone by the time the new
// one can be asked, and a core that is not there refuses everything: what it said
// while it was there is what counts.
func TestCoreAccepts_RemembersWhatTheInstalledCoreSaid(t *testing.T) {
	for _, c := range []struct {
		name      string
		oldSaidNo []string // what the installed core refused while it was there
		wantErr   string
	}{
		{"the old core took the profile, so the new one is to blame", nil, `profile "one": no such feature`},
		{"a profile no core takes still does not count", []string{"one.invalid"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeCores{refuses: map[string][]string{"new": {"one.invalid"}, "old": c.oldSaidNo}}
			f.install(t)
			check := CoreAccepts(context.Background(), twoSlots(), "old")
			if err := check.Remember(); err != nil {
				t.Fatal(err)
			}
			f.refuses["old"] = []string{"one.invalid", "two.invalid"} // removed to make room
			if got := errText(check.Accepts("new")); got != c.wantErr {
				t.Errorf("error = %q, want %q", got, c.wantErr)
			}
			for _, a := range f.asked[2:] {
				if strings.HasPrefix(a, "old ") {
					t.Errorf("the core that is gone was asked again: %q", f.asked)
				}
			}
		})
	}
}

func TestCoreAccepts_InconclusiveCheck(t *testing.T) {
	orig := validateCore
	t.Cleanup(func() { validateCore = orig })
	for _, cached := range []bool{false, true} {
		for _, failing := range []string{"old", "new"} {
			for _, cause := range []error{context.DeadlineExceeded, context.Canceled, os.ErrPermission, errors.New("temporary file failed")} {
				validateCore = func(_ context.Context, bin string, _ []byte, _ []string) error {
					if bin == failing {
						return cause
					}
					return &xrayctl.ConfigRejection{Err: errors.New("unsupported")}
				}
				check := CoreAccepts(context.Background(), twoSlots(), "old")
				if cached {
					err := check.Remember()
					if failing == "old" {
						if !errors.Is(err, cause) || !errors.Is(err, xraycore.ErrCheckInconclusive) {
							t.Fatalf("before removal: got %v, want %v", err, cause)
						}
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				err := check.Accepts("new")
				if !errors.Is(err, cause) || !errors.Is(err, xraycore.ErrCheckInconclusive) {
					t.Fatalf("cached=%v, failed=%s: got %v, want %v", cached, failing, err, cause)
				}
			}
		}
	}
}

func TestCoreAccepts_AbsentCoreOnlyOnFreshInstall(t *testing.T) {
	orig := validateCore
	t.Cleanup(func() { validateCore = orig })
	old := filepath.Join(t.TempDir(), "xray")
	validateCore = func(_ context.Context, bin string, _ []byte, _ []string) error {
		if bin == old {
			return os.ErrNotExist
		}
		return &xrayctl.ConfigRejection{Err: errors.New("unsupported")}
	}
	check := CoreAccepts(context.Background(), twoSlots(), old)
	if err := check.Accepts("new"); err != nil {
		t.Fatalf("fresh install failed: %v", err)
	}
	if err := os.WriteFile(old, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := check.Accepts("new"); !errors.Is(err, xraycore.ErrCheckInconclusive) {
		t.Fatalf("the old core exists, only a test file was missing: %v", err)
	}
}

// CoreLoads speaks about the core in place, so nobody else is asked.
func TestCoreLoads(t *testing.T) {
	f := &fakeCores{refuses: map[string][]string{"core": {"two.invalid"}}}
	f.install(t)
	if got, want := errText(CoreLoads(context.Background(), twoSlots(), "core")), `profile "two": no such feature`; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
	if want := []string{"core one.invalid", "core two.invalid"}; !slices.Equal(f.asked, want) {
		t.Errorf("asked %q, want %q", f.asked, want)
	}
	if err := CoreLoads(context.Background(), twoSlots(), "another"); err != nil {
		t.Errorf("a core that takes both: %v", err)
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// The check is only worth something if it covers what the daemon really runs:
// every inbound the config switches on, and a sidecar port for naive (without
// one the config cannot be rendered, and the check would silently pass).
func TestCoreAccepts_ChecksTheWholeProductionConfig(t *testing.T) {
	cfg := twoSlots()
	cfg.Profiles[0] = naiveProfile("naive")
	cfg.BackupIndex = 0
	cfg.AdaptiveRoute.Enabled = true
	cfg.TunTransport.Enabled = true
	f := &fakeCores{}
	f.install(t)
	if err := CoreAccepts(context.Background(), cfg, "old").Accepts("new"); err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 1 {
		t.Fatalf("asked %q, want one check of the naive profile", f.asked)
	}
	for _, want := range []string{`"socks-in"`, `"http-in"`, `"tun-in"`, `"transparent-in"`, xrayctl.TunProbeDevice} {
		if !strings.Contains(string(f.last), want) {
			t.Errorf("the checked config lacks %s:\n%s", want, f.last)
		}
	}
}
