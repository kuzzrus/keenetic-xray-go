package health

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// TestMain lets the test binary stand in for xray: like the real core, which
// unpacks itself first, it opens its port only some time after it was started.
func TestMain(m *testing.M) {
	switch os.Getenv("HEALTH_TEST_HELPER") {
	case "slow-listen":
		time.Sleep(700 * time.Millisecond)
		ln, err := net.Listen("tcp", os.Getenv("HEALTH_TEST_ADDR"))
		if err != nil {
			os.Exit(3)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(0)
			}
			_ = c.Close()
		}
	case "exit":
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// helperSweeper is a Sweeper that really starts a process -- the test binary in
// the given role -- and probes with probe.
func helperSweeper(t *testing.T, role string, probe func(context.Context, xrayctl.ProbeOptions) error) *Sweeper {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0") // a port nobody uses
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return &Sweeper{
		XrayBinary: os.Args[0],
		ConfigPath: filepath.Join(t.TempDir(), "scratch.json"),
		Port:       port,
		Env: []string{
			"HEALTH_TEST_HELPER=" + role,
			"HEALTH_TEST_ADDR=" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		},
		genConfig: func(config.XrayConfigOptions) ([]byte, error) { return []byte("{}"), nil },
		probe:     probe,
	}
}

// The seconds a core needs to unpack itself are not the server's latency, and
// must not cost the probe its attempts.
func TestSweepOnce_WaitsForTheCoreBeforeProbing(t *testing.T) {
	probes := 0
	sw := helperSweeper(t, "slow-listen", func(ctx context.Context, opts xrayctl.ProbeOptions) error {
		probes++
		conn, err := net.DialTimeout("tcp", opts.Proxy.Host, time.Second)
		if err != nil {
			return err
		}
		return conn.Close()
	})
	st := sw.SweepOnce(context.Background(), []config.Profile{
		fakeProfile("A", "a.example.com", 443),
		fakeProfile("B", "b.example.com", 443), // on the port A's core has just left
	})
	if len(st.Results) != 2 || probes != 2 {
		t.Fatalf("results %+v after %d probes, want 2 and 2", st.Results, probes)
	}
	for _, r := range st.Results {
		if !r.OK {
			t.Errorf("%s: %q, want OK: the probe ran before the core was listening", r.Remark, r.Detail)
		}
		if r.LatencyMS >= 500 {
			t.Errorf("%s: latency %d ms counts the core starting up", r.Remark, r.LatencyMS)
		}
	}
}

func TestSweepOnce_CoreThatDiesIsReportedAtOnce(t *testing.T) {
	probed := false
	sw := helperSweeper(t, "exit", func(context.Context, xrayctl.ProbeOptions) error { probed = true; return nil })
	start := time.Now()
	st := sw.SweepOnce(context.Background(), []config.Profile{fakeProfile("A", "a.example.com", 443)})
	if took := time.Since(start); took > scratchReadyTimeout/2 {
		t.Errorf("a core that exits right away was waited for %s", took)
	}
	if len(st.Results) != 1 || st.Results[0].OK || st.Results[0].Detail != "xray не стартовал" || probed {
		t.Errorf("results %+v, probed %v", st.Results, probed)
	}
}

func TestWaitListening_StopsWithItsContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitListening(ctx, addr, nil, time.Minute); err == nil {
		t.Error("nothing listens there, want an error")
	}
	if err := waitListening(context.Background(), addr, nil, 50*time.Millisecond); err == nil {
		t.Error("nothing listens there, want an error once the limit has passed")
	}
}

// A sweep starts a core per profile, every few minutes, for as long as the
// daemon runs. What os/exec keeps for a command must go when the core does.
func TestStartScratchXray_LeavesNoGoroutinesBehind(t *testing.T) {
	sw := helperSweeper(t, "exit", nil)
	before := runtime.NumGoroutine()
	const cores = 12
	for i := 0; i < cores; i++ {
		if stop, err := sw.startScratchXray(context.Background(), sw.ConfigPath); err == nil {
			stop()
			t.Fatal("setup: a core that exits at once was reported as started")
		}
	}
	after := runtime.NumGoroutine()
	for end := time.Now().Add(3 * time.Second); after > before+2 && time.Now().Before(end); after = runtime.NumGoroutine() {
		time.Sleep(50 * time.Millisecond)
	}
	if after > before+2 {
		t.Errorf("%d goroutines before starting %d cores, %d after they are gone", before, cores, after)
	}
}
