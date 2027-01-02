package adaptiveroute

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// `explain` asks from a process of its own whether a connection to the set is
// redirected. That is the TCP rules: not the QUIC REJECT, which a router may be
// unable to hold, and not "no" where the rules could not be read.
func TestTCPRedirect(t *testing.T) {
	opts := RedirectOptions{SetName: "keenetic_xray_adaptive", Port: 12345, LANInterfaces: []string{"br0"}}
	ctx := context.Background()

	// The rules are there; the REJECT is not, and this process was never told
	// that the router cannot have one.
	fakeSystemWithForward(t, natDumpFor("keenetic_xray_adaptive", 12345, "br0"), "-P FORWARD ACCEPT\n", true, nil)
	if RedirectInPlace(ctx, opts) {
		t.Fatal("the drift check is expected to want the REJECT here: the test is of what sets the two apart")
	}
	if in, err := TCPRedirect(ctx, opts); !in || err != nil {
		t.Errorf("TCPRedirect = %v, %v; want the rules found", in, err)
	}

	// Taken out, as the daemon does while the tunnel is down.
	fakeSystemWithForward(t, "-P PREROUTING ACCEPT\n", "-P FORWARD ACCEPT\n", true, nil)
	if in, err := TCPRedirect(ctx, opts); in || err != nil {
		t.Errorf("TCPRedirect = %v, %v; want no rules and no error", in, err)
	}

	// Half of them is not the redirect.
	half := "-A PREROUTING -i br0 -p tcp -m set --match-set keenetic_xray_adaptive dst --dport 80 -j REDIRECT --to-ports 12345\n"
	fakeSystemWithForward(t, half, "-P FORWARD ACCEPT\n", true, nil)
	if in, err := TCPRedirect(ctx, opts); in || err != nil {
		t.Errorf("TCPRedirect = %v, %v; want no: tcp/443 is not redirected", in, err)
	}

	// On another interface is not on this one.
	fakeSystemWithForward(t, natDumpFor("keenetic_xray_adaptive", 12345, "br1"), "-P FORWARD ACCEPT\n", true, nil)
	if in, err := TCPRedirect(ctx, opts); in || err != nil {
		t.Errorf("TCPRedirect = %v, %v; want no: the rules are for br1", in, err)
	}

	// A rule for other ports is not the rule, though it begins the same.
	for what, dump := range map[string]string{
		"other ports of the site": strings.NewReplacer("--dport 80 ", "--dport 8080 ", "--dport 443 ", "--dport 4430 ").Replace(natDumpFor("keenetic_xray_adaptive", 12345, "br0")),
		"another port of ours":    natDumpFor("keenetic_xray_adaptive", 123456, "br0"),
		"another set":             natDumpFor("keenetic_xray_adaptive2", 12345, "br0"),
		// An option with a "!" before it says the opposite of the option.
		"every interface but this one": strings.ReplaceAll(natDumpFor("keenetic_xray_adaptive", 12345, "br0"), "-i br0 ", "! -i br0 "),
		"every address but the set's":  strings.ReplaceAll(natDumpFor("keenetic_xray_adaptive", 12345, "br0"), "--match-set keenetic_xray_adaptive dst", "! --match-set keenetic_xray_adaptive dst"),
	} {
		fakeSystemWithForward(t, dump, "-P FORWARD ACCEPT\n", true, nil)
		if in, err := TCPRedirect(ctx, opts); in || err != nil {
			t.Errorf("%s: TCPRedirect = %v, %v; want no", what, in, err)
		}
	}

	// Could not be read: that is not "no".
	fakeSystemWithForward(t, "", "", true, nil)
	iptablesListNAT = func(context.Context) (string, error) { return "", errors.New("exec: iptables: not found") }
	if in, err := TCPRedirect(ctx, opts); in || err == nil {
		t.Errorf("TCPRedirect = %v, %v; want an error", in, err)
	}
	if _, err := TCPRedirect(ctx, RedirectOptions{}); err == nil {
		t.Error("no error for options that name no set")
	}
}
