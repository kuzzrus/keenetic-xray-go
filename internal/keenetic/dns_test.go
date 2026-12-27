package keenetic

import (
	"context"
	"strings"
	"testing"
)

const dnsRunningConfig = `!
service dns-proxy
!
dns-proxy
    rebind-protect auto
    route object-group domain-list0 Proxy0 auto
    route object-group keenetic-xray-yt Wireguard4 auto
    tls upstream 9.9.9.9 sni dns.quad9.net
    https upstream https://dns.example.net/dns-query/router dnsm
    https upstream https://dns.google/dns-query dnsm
!
mdns
    reflector enforce
!
`

func dnsFake(t *testing.T) *[]string {
	return fakeNdmc(t, map[string]string{
		"show version":        "            title: 5.1.3\n",
		"show running-config": dnsRunningConfig,
	})
}

func TestReadDNSUpstreams(t *testing.T) {
	dnsFake(t)
	live, err := ShowDNS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(live.TLS) != 1 || live.TLS[0].IP != "9.9.9.9" || live.TLS[0].SNI != "dns.quad9.net" {
		t.Errorf("TLS = %+v", live.TLS)
	}
	if len(live.HTTPS) != 2 {
		t.Fatalf("HTTPS = %+v", live.HTTPS)
	}
	// sorted: adg... before dns.google
	if live.HTTPS[0].URL != "https://dns.example.net/dns-query/router" || live.HTTPS[1].URL != "https://dns.google/dns-query" {
		t.Errorf("HTTPS = %+v", live.HTTPS)
	}
}

func TestApplyDNS_AddsAndRemovesOnlyManaged(t *testing.T) {
	sent := dnsFake(t)

	// Want: keep Google DoH, add Cloudflare DoT, drop the Quad9 DoT
	// (it's managed). The operator's own dns.example.net DoH is NOT in the
	// managed set -> must survive.
	rep, err := ApplyDNS(context.Background(), DNSDesired{
		TLS:              []DNSUpstreamTLS{{IP: "1.1.1.1", SNI: "one.one.one.one"}},
		HTTPS:            []DNSUpstreamHTTPS{{URL: "https://dns.google/dns-query"}},
		ManagedTLSIPs:    []string{"9.9.9.9", "1.1.1.1"},
		ManagedHTTPSURLs: []string{"https://dns.google/dns-query", "https://dns.quad9.net/dns-query"},
	})
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(*sent, "\n")
	want := []string{
		"dns-proxy tls upstream 1.1.1.1 sni one.one.one.one",
		"no dns-proxy tls upstream 9.9.9.9",
		"system configuration save",
	}
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Errorf("expected command %q in:\n%s", w, joined)
		}
	}
	if strings.Contains(joined, "dns.example.net") {
		t.Errorf("touched the user's own DoH upstream:\n%s", joined)
	}
	if strings.Contains(joined, "dns-proxy https upstream https://dns.google/dns-query dnsm") {
		t.Errorf("re-added a DoH upstream that was already present:\n%s", joined)
	}
	if len(rep.TLSAdded) != 1 || len(rep.TLSRemoved) != 1 || rep.HTTPSAdded != nil {
		t.Errorf("report = %+v", rep)
	}
}

func TestApplyDNS_NoChangeNoSave(t *testing.T) {
	sent := dnsFake(t)
	rep, err := ApplyDNS(context.Background(), DNSDesired{
		TLS:              []DNSUpstreamTLS{{IP: "9.9.9.9", SNI: "dns.quad9.net"}},
		HTTPS:            []DNSUpstreamHTTPS{{URL: "https://dns.google/dns-query"}},
		ManagedTLSIPs:    []string{"9.9.9.9"},
		ManagedHTTPSURLs: []string{"https://dns.google/dns-query"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range *sent {
		if c == "system configuration save" {
			t.Error("saved despite no changes")
		}
	}
	if rep.Saved {
		t.Error("rep.Saved true on a no-op")
	}
}

func TestApplyDNS_SNIChangeReplaces(t *testing.T) {
	sent := dnsFake(t)
	_, err := ApplyDNS(context.Background(), DNSDesired{
		TLS:           []DNSUpstreamTLS{{IP: "9.9.9.9", SNI: "dns10.quad9.net"}}, // same IP, new SNI
		ManagedTLSIPs: []string{"9.9.9.9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*sent, "\n")
	if !strings.Contains(joined, "no dns-proxy tls upstream 9.9.9.9") ||
		!strings.Contains(joined, "dns-proxy tls upstream 9.9.9.9 sni dns10.quad9.net") {
		t.Errorf("SNI change should drop+re-add:\n%s", joined)
	}
}

func TestClearDNS(t *testing.T) {
	sent := dnsFake(t)
	_, err := ClearDNS(context.Background(),
		[]string{"9.9.9.9"},
		[]string{"https://dns.google/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*sent, "\n")
	if !strings.Contains(joined, "no dns-proxy tls upstream 9.9.9.9") ||
		!strings.Contains(joined, "no dns-proxy https upstream https://dns.google/dns-query") {
		t.Errorf("ClearDNS should remove both managed upstreams:\n%s", joined)
	}
	if strings.Contains(joined, "dns.example.net") {
		t.Errorf("ClearDNS touched an unmanaged upstream:\n%s", joined)
	}
}

func TestSetLocalNameServer(t *testing.T) {
	sent := fakeNdmc(t, nil)
	if err := SetLocalNameServer(context.Background(), "192.168.1.1", 5353, true); err != nil {
		t.Fatalf("on: %v", err)
	}
	if got := strings.Join(*sent, "|"); got != "ip name-server 192.168.1.1:5353|system configuration save" {
		t.Errorf("on sent %q", got)
	}

	sent2 := fakeNdmc(t, nil)
	if err := SetLocalNameServer(context.Background(), "192.168.1.1", 5353, false); err != nil {
		t.Fatalf("off: %v", err)
	}
	if got := strings.Join(*sent2, "|"); got != "no ip name-server 192.168.1.1:5353|system configuration save" {
		t.Errorf("off sent %q", got)
	}
}

func TestLocalNameServerActive(t *testing.T) {
	fakeNdmc(t, map[string]string{"show running-config": "system\n!\nip name-server 192.168.1.1:5353\n!\n"})
	if on, err := LocalNameServerActive(context.Background(), "192.168.1.1", 5353); err != nil || !on {
		t.Errorf("expected active, got %v %v", on, err)
	}

	fakeNdmc(t, map[string]string{"show running-config": "system\n    ip name-server 192.168.1.1:5353 mydomain on ISP\n!\n"})
	if on, err := LocalNameServerActive(context.Background(), "192.168.1.1", 5353); err != nil || !on {
		t.Errorf("expected active with trailing tokens, got %v %v", on, err)
	}

	fakeNdmc(t, map[string]string{"show running-config": "system\n!\n"})
	if on, err := LocalNameServerActive(context.Background(), "192.168.1.1", 5353); err != nil || on {
		t.Errorf("expected inactive, got %v %v", on, err)
	}
}

// TestApplyDNS_SavedOnlyWhenTheSaveWorked: same R-8 bug as ApplyRoutes.
func TestApplyDNS_SavedOnlyWhenTheSaveWorked(t *testing.T) {
	want := DNSDesired{
		TLS:           []DNSUpstreamTLS{{IP: "1.1.1.1", SNI: "one.one.one.one"}},
		ManagedTLSIPs: []string{"1.1.1.1"},
	}
	for _, saveFails := range []bool{false, true} {
		dnsFake(t)
		if saveFails {
			failSave(t)
		}
		rep, err := ApplyDNS(context.Background(), want)
		if (err != nil) != saveFails {
			t.Errorf("save fails=%v: err = %v", saveFails, err)
		}
		if rep.Saved == saveFails {
			t.Errorf("save fails=%v: Saved = %v", saveFails, rep.Saved)
		}
	}
}
