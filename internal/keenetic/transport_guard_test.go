package keenetic

import (
	"slices"
	"strings"
	"testing"
)

func TestGuardedWGOff(t *testing.T) {
	const ours = "interface Wireguard4\n    description keenetic-xray-wg\n    up\n"
	active := DesiredRoute{Group: RouteGroupPrefix + "work", Iface: "Wireguard4"}
	inactive := active
	inactive.Disabled = true
	for _, tc := range []struct {
		name, rc string
		lists    []DesiredRoute
		block    string
	}{
		{"enabled list", ours, []DesiredRoute{active}, "work"},
		{"disabled list", ours, []DesiredRoute{inactive}, ""},
		{"manual DNS", ours + "!\ndns-proxy\n    route object-group media Wireguard4 auto reject\n", nil, "media"},
		{"static", ours + "ip route 10.1.0.0 255.255.0.0 Wireguard4 auto\n", nil, "маршруте"},
		{"policy", ours + "ip policy Policy1\n    permit global Wireguard4 order 0\n", nil, "политике"},
		{"default", ours + "    ip global 123\n", nil, "интернет"},
		{"other", ours + "    no ip global\nip policy Policy1\n    description Wireguard4\n    permit global Wireguard40 order 0\n", nil, ""},
		{"unmarked", "interface Wireguard4\n    description personal\n", nil, "принадлежит"},
		{"moved", strings.ReplaceAll(ours, "Wireguard4", "Wireguard5"), nil, "принадлежит"},
		{"empty", "", nil, "отменено"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := fakeNdmc(t, map[string]string{"show running-config": tc.rc})
			_, err := ClearUnusedWGTransport(t.Context(), "Wireguard4", tc.lists)
			want := []string{"show running-config"}
			if tc.block == "" {
				if err != nil {
					t.Fatal(err)
				}
				want = append(want, "no interface Wireguard4", "system configuration save")
			} else if err == nil || !strings.Contains(err.Error(), tc.block) {
				t.Fatalf("expected refusal mentioning %s, got %v", tc.block, err)
			}
			if !slices.Equal(*sent, want) {
				t.Fatalf("router commands: %q, want %q", *sent, want)
			}
		})
	}
}

func TestClearOrphanTransports(t *testing.T) {
	for _, tun := range []bool{false, true} {
		iface, marker, clear := "Wireguard4", WGIfaceMarker, ClearUnusedWGTransport
		if tun {
			iface, marker, clear = "OpkgTun4", TunIfaceMarker, ClearUnusedTunTransport
		}
		ours := "interface " + iface + "\n    description " + marker + "\n"
		for _, tc := range []struct {
			name, rc      string
			block, remove bool
		}{
			{"missing", "interface Bridge0\n", false, false},
			{"unmarked", "interface " + iface + "\n    description personal\n", false, false},
			{"disabled but routed", ours + "ip route 10.1.0.0 255.255.0.0 " + iface + " auto\n", true, false},
			{"free", ours, false, true},
		} {
			t.Run(iface+"/"+tc.name, func(t *testing.T) {
				sent := fakeNdmc(t, map[string]string{"show running-config": tc.rc, "show interface " + iface: "link: down\nconnected: no\n"})
				removed, err := clear(t.Context(), "", nil)
				want := []string{"show running-config"}
				if tc.remove {
					if tun {
						want = append(want, "show interface "+iface)
					}
					want = append(want, "no interface "+iface, "system configuration save")
				}
				if (err != nil) != tc.block || (removed == iface) != tc.remove || !slices.Equal(*sent, want) {
					t.Fatalf("removed=%q err=%v commands=%q want=%q", removed, err, *sent, want)
				}
			})
		}
	}
}

func TestGuardedTunHeld(t *testing.T) {
	for _, state := range []string{"link: up\nconnected: yes\n", ""} {
		sent := fakeNdmc(t, map[string]string{
			"show running-config":     "interface OpkgTun4\n    description keenetic-xray-tun\n",
			"show interface OpkgTun4": state,
		})
		if _, err := ClearUnusedTunTransport(t.Context(), "", nil); err == nil || len(*sent) != 2 {
			t.Fatalf("state=%q, err=%v, commands=%q", state, err, *sent)
		}
	}
}

func TestGuardedProxyPorts(t *testing.T) {
	const rc = "interface Bridge0\n    ip address 192.168.10.1 255.255.255.0\ninterface Proxy0\n    proxy upstream 127.0.0.1 1080\n    up\ninterface Proxy2\n    proxy upstream "
	for _, tc := range []struct {
		name, endpoint string
		blocked        bool
	}{
		{"HTTP on another proxy", "192.168.10.1 1081\n    up", true},
		{"loopback", "127.0.0.1 1081\n    up", true},
		{"remote same port", "203.0.113.1 1081\n    up", false},
		{"different port", "192.168.10.1 10810\n    up", false},
		{"off and unused", "192.168.10.1 1081\n    down", false},
		{"off with active route", "192.168.10.1 1081\n    down\ndns-proxy\n    route object-group games Proxy2 auto", true},
		{"bad upstream", "127.0.0.1 unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := fakeNdmc(t, map[string]string{"show running-config": rc + tc.endpoint + "\n"})
			err := CheckProxyPortUnused(t.Context(), 1081, "", nil)
			if (err != nil) != tc.blocked || !slices.Equal(*sent, []string{"show running-config"}) {
				t.Fatalf("err=%v, commands=%q", err, *sent)
			}
		})
	}
}

func TestGuardedInterfaceOff(t *testing.T) {
	rc := "interface OpkgTun0\n    description keenetic-xray-tun\ninterface Proxy0\n    up\n"
	fakeNdmc(t, map[string]string{"show running-config": rc + "dns-proxy\n    route object-group work Proxy0 auto\n"})
	if err := CheckInterfaceUnused(t.Context(), "Proxy0", nil); err == nil {
		t.Fatal("dropped proxy with a manual route")
	}
	if err := CheckInterfaceUnused(t.Context(), "OpkgTun0", nil); err != nil {
		t.Fatal(err)
	}
}
