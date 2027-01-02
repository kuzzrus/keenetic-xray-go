package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

func TestTransportOffGuardCLI(t *testing.T) {
	const ndmc = `#!/bin/sh
echo "$2" >> "$TEST_LOG"
case "$2" in
    "show running-config")
        echo 'interface Proxy0
    up
interface Wireguard2
    description keenetic-xray-wg
interface OpkgTun3
    description keenetic-xray-tun
ip policy Policy1
    permit global Proxy0 order 0' ;;
    "show interface OpkgTun3") echo 'link: down
connected: no' ;;
esac
`
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"proxy move", []string{"proxy0", "set", "--interface=Proxy1", "--lan-ip=192.168.1.1"}, "show running-config\n"},
		{"orphan WG", []string{"transport", "wg", "off"}, "show running-config\nno interface Wireguard2\nsystem configuration save\n"},
		{"orphan TUN", []string{"transport", "tun", "off"}, "show running-config\nshow interface OpkgTun3\nno interface OpkgTun3\nsystem configuration save\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log, file := filepath.Join(dir, "log"), filepath.Join(dir, "config.json")
			t.Setenv("KEENETIC_XRAY_CONFIG", file)
			t.Setenv("PATH", dir)
			t.Setenv("TEST_LOG", log)
			if err := os.WriteFile(filepath.Join(dir, "ndmc"), []byte(ndmc), 0o755); err != nil {
				t.Fatal(err)
			}
			cfg := config.Default()
			cfg.Proxy0.Enabled = true
			if err := cfg.Save(file); err != nil {
				t.Fatal(err)
			}
			err := run(tc.args)
			if tc.args[0] == "proxy0" {
				if err == nil || !strings.Contains(err.Error(), "политике") {
					t.Fatalf("expected a refusal for the active policy, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(log); err != nil || string(got) != tc.want {
				t.Fatalf("commands=%q, want %q, err=%v", got, tc.want, err)
			}
			if got, err := config.Load(file); err != nil || got.Proxy0.IfaceName() != "Proxy0" {
				t.Fatalf("config changed or unreadable: %v", err)
			}
		})
	}
}
