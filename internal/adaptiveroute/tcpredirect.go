package adaptiveroute

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// TCPRedirect says whether the rules that send the set's TCP connections into
// the tunnel are in place for every LAN interface of opts: those alone, apart
// from the QUIC REJECT, and with an error where the rules could not be read.
//
// RedirectInPlace is the daemon's drift check, and it answers another
// question. It says "no" when iptables could not be run, which is right for
// "put the rules back" and wrong for "the site goes direct". And it counts
// the QUIC REJECT unless the daemon found that the router cannot hold one
// (QUICRejectProblem), which a command run beside the daemon has no way to
// know: on such a router it would say "no" for good.
func TCPRedirect(ctx context.Context, opts RedirectOptions) (bool, error) {
	if err := opts.validate(); err != nil {
		return false, err
	}
	out, err := iptablesListNAT(ctx)
	if err != nil {
		return false, fmt.Errorf("iptables: %w", err)
	}
	var rules [][]string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "-A" && f[1] == "PREROUTING" {
			rules = append(rules, f)
		}
	}
	for _, iface := range opts.LANInterfaces {
		for _, p := range redirectPorts {
			want := [][]string{
				{"-i", iface}, {"-p", p.proto}, {"--match-set", opts.SetName, "dst"},
				{"--dport", strconv.Itoa(p.port)}, {"-j", "REDIRECT"}, {"--to-ports", strconv.Itoa(opts.Port)},
			}
			if !slices.ContainsFunc(rules, func(rule []string) bool { return hasArgs(rule, want) }) {
				return false, nil
			}
		}
	}
	return true, nil
}

// hasArgs reports whether rule, the words of an `iptables -S` line, has every
// one of want: an option with its values, as words of their own one after the
// other. Looked for as text, "--dport 80" was found in "--dport 8080" and
// "--to-ports 1234" in "--to-ports 12345". An option with a "!" before it says
// the opposite: `! -i br0` is every interface but that one.
func hasArgs(rule []string, want [][]string) bool {
	for _, arg := range want {
		found := false
		for i := 0; i+len(arg) <= len(rule) && !found; i++ {
			found = slices.Equal(rule[i:i+len(arg)], arg) && (i == 0 || rule[i-1] != "!")
		}
		if !found {
			return false
		}
	}
	return true
}
