package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/naivecore"
)

// cmdEnsureNaiveCore installs a runnable `naive` binary if one isn't
// already present, or replaces one of another version than the pin (the
// .ipk's postinst calls it on every agent update of a router that has
// naive) -- the mirrored build from this project's
// naive-core/<ver> releases. Unlike xray-core there's no opkg fallback
// (naive isn't in any Entware feed) and no per-router version pin to
// persist yet: this just fetches naivecore.PinnedVersion.
//
//	--force   reinstall even if the pinned naive already runs at the destination
//	--timeout=DUR   give up after DUR (default 6m); postinst uses a short one,
//	                since the tunnel is down while it runs
func cmdEnsureNaiveCore(args []string) error {
	force, timeout := false, 6*time.Minute
	for _, a := range args {
		if a == "--force" {
			force = true
		}
		if v, ok := strings.CutPrefix(a, "--timeout="); ok {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return fmt.Errorf("--timeout=%s: want a positive duration such as 2m", v)
			}
			timeout = d
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	src, err := naivecore.Ensure(ctx, naivecore.Options{
		Dest:    naiveBinaryPath(),
		Force:   force,
		BaseURL: os.Getenv("KEENETIC_XRAY_NAIVE_BASE_URL"), // "" -> the real release URL; overridable for tests
	})
	if err != nil {
		return fmt.Errorf("ensuring naive: %w", err)
	}
	fmt.Printf("naive ready (%s, %s) at %s\n", src, naivecore.PinnedVersion, naiveBinaryPath())
	if src == "vendored" {
		fmt.Println("a naive process that is already running keeps its old version until the service restarts: /opt/etc/init.d/S99keenetic-xray restart")
	}
	return nil
}
