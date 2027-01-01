package adaptiveroute

import (
	"context"
	"fmt"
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
	lines := strings.Split(out, "\n")
	matchSet := "--match-set " + opts.SetName + " dst"
	toPorts := "--to-ports " + strconv.Itoa(opts.Port)
	for _, iface := range opts.LANInterfaces {
		for _, p := range redirectPorts {
			if !anyLineHasAll(lines, "-A PREROUTING ", "-i "+iface+" ", "-p "+p.proto+" ", matchSet,
				"--dport "+strconv.Itoa(p.port), "-j REDIRECT", toPorts) {
				return false, nil
			}
		}
	}
	return true, nil
}
