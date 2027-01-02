package adaptiveroute

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRuleChangesAreSerialized(t *testing.T) {
	sent, sets := fakeSystem(t, "", true, nil)
	unlock, err := lockRules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	err = ClearRedirect(ctx)
	unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second writer: %v", err)
	}
	refused := errors.New("disabled while waiting")
	opts := RedirectOptions{SetName: RedirectSetName, Port: 12080, LANInterfaces: []string{"br0"},
		Check: func() error { return refused }}
	if err := EnsureRedirect(t.Context(), opts); !errors.Is(err, refused) {
		t.Fatalf("guard: %v", err)
	}
	if len(*sent)+len(*sets) != 0 {
		t.Fatal("stale repair touched rules or ipset")
	}
}

func TestOnlyOwnUncommentedAndLegacyRules(t *testing.T) {
	const rule = "-A PREROUTING -i br0 -p tcp -m set --match-set " + RedirectSetName + " dst -j REDIRECT --to-ports 12080"
	for _, line := range []string{rule, strings.Replace(rule, "-p tcp", "-p udp", 1)} {
		if ownedRule(line, RedirectSetName, "PREROUTING") == nil {
			t.Errorf("missed %s", line)
		}
	}
	for _, line := range []string{
		strings.Replace(rule, " dst", " src", 1),
		strings.Replace(rule, " -j", " -m comment --comment another-owner -j", 1),
		strings.Replace(rule, RedirectSetName, "other", 1) + " -m comment --comment " + redirectComment,
	} {
		if ownedRule(line, RedirectSetName, "PREROUTING") != nil {
			t.Errorf("would delete %s", line)
		}
	}
}

func TestNeverDeleteAnotherSetsRules(t *testing.T) {
	for _, name := range []string{"unblock", RedirectSetName + "_other"} {
		t.Run(name, func(t *testing.T) {
			nat := "-A PREROUTING -i br0 -p tcp -m set --match-set " + name + " dst --dport 443 -j REDIRECT --to-ports 1181\n"
			fwd := "-A FORWARD -i br0 -p udp -m set --match-set " + name + " dst --dport 443 -j REJECT --reject-with icmp-port-unreachable\n"
			sent, _ := fakeSystemWithForward(t, nat, fwd, true, nil)
			ctx := context.Background()
			if err := ClearRedirect(ctx); err != nil {
				t.Fatal(err)
			}
			opts := RedirectOptions{SetName: RedirectSetName, Port: 12080, LANInterfaces: []string{"br0"}}
			if err := EnsureRedirect(ctx, opts); err != nil {
				t.Fatal(err)
			}
			for _, cmd := range *sent {
				if strings.Contains(cmd, "-D ") {
					t.Errorf("deleted another package's rule: %s", cmd)
				}
			}
		})
	}
}

func TestClearRedirectSurfacesErrors(t *testing.T) {
	failure := errors.New("xtables busy")
	t.Run("list", func(t *testing.T) {
		sent, _ := fakeSystemWithForward(t, "", forwardRejectLine(RedirectSetName, "br0"), true, nil)
		iptablesListNAT = func(context.Context) (string, error) { return "", failure }
		if err := ClearRedirect(context.Background()); !errors.Is(err, failure) {
			t.Errorf("listing error lost: %v", err)
		}
		if len(*sent) != 1 || !strings.HasPrefix((*sent)[0], "-D FORWARD ") {
			t.Errorf("must still attempt the second chain: %v", *sent)
		}
	})
	t.Run("delete", func(t *testing.T) {
		fakeSystem(t, natDumpFor(RedirectSetName, 12080, "br0"), true, nil)
		iptablesRun = func(context.Context, ...string) error { return failure }
		if err := ClearRedirect(context.Background()); !errors.Is(err, failure) {
			t.Errorf("deletion error lost: %v", err)
		}
	})
	t.Run("rule remains", func(t *testing.T) {
		fakeSystem(t, natDumpFor(RedirectSetName, 12080, "br0"), true, nil)
		iptablesRun = func(context.Context, ...string) error { return nil }
		if err := ClearRedirect(context.Background()); err == nil {
			t.Fatal("declared success with a live REDIRECT")
		}
	})
}
