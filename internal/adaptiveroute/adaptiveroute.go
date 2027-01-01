// Package adaptiveroute is the dataplane half of Susanin Phase 2 (see
// docs/HANDOFF-susanin.md and internal/config.TransparentOptions): an
// ipset holding IPs this project's own classifier has confirmed are
// blocked, and two iptables rules per LAN interface that act on any
// packet to one of those IPs:
//
//   - TCP 80/443: a REDIRECT in nat/PREROUTING to xray's local
//     dokodemo-door inbound instead of DIRECT;
//   - QUIC (UDP 443): a REJECT with ICMP port-unreachable in
//     filter/FORWARD. UDP cannot be REDIRECTed into the dokodemo inbound
//     (the kernel rewrites the destination before xray's socket sees the
//     datagram, and for UDP -- unlike TCP's SO_ORIGINAL_DST -- there is no
//     way to recover it), so a redirected QUIC datagram used to be
//     forwarded through the tunnel to the router's own address and die
//     there. An instant ICMP error sends the client straight to TCP
//     instead, which the REDIRECT above carries. Reject, not drop: a
//     dropped QUIC makes the client sit out its own timeout first.
//
// Set membership is the classifier's job (not built here); this package
// only owns the ipset CRUD and those rules.
//
// Deliberately scoped to only the ipset named by RedirectOptions.SetName
// -- the rules must never match a blanket "port 443" or anything derived
// from this project's own routes/preset object-groups, only IPs the
// classifier put there itself (see the "Phase 2 concrete design" note in
// memory / the plan doc for why: traffic our own routes/presets already
// send DIRECT-and-then-some-other-way must never be pulled into this
// path too).
package adaptiveroute

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/iptables"
	"github.com/kuzzrus/keenetic-xray-go/internal/opkg"
)

// RedirectSetName is the one ipset this project's adaptive-routing
// feature uses everywhere -- both cmd/keenetic-xray's CLI (`transport
// adaptive`) and internal/botcontrol's bot screen need to agree on the
// exact same set to create/query, so it lives here (rather than as a
// private constant duplicated in each caller) as the single source of
// truth.
const RedirectSetName = "keenetic_xray_adaptive"

// The points below are the only places this package touches the system
// -- injectable, same convention as keenetic.iptablesRun/ndmcRun, so the
// rule-shaping logic is testable without real iptables/ipset.
//
// ipsetRun deliberately uses CombinedOutput, not Run: a plain
// Run leaves stdout+stderr connected to nothing, so a failure surfaces
// as a bare "exit status 1" with the tool's own real complaint (e.g.
// ipset's "Kernel error received: ..." when a set type's kernel module
// isn't loaded) silently discarded -- confirmed live, this exact gap
// hid the actual reason `ipset create ... hash:net ...` failed on one
// router. runLogged folds that output into the returned error so it
// reaches whoever's reporting the failure (CLI stdout, `keenetic-xray
// logs`, ...) instead of vanishing.
var (
	iptablesRun     = iptables.Run
	iptablesListNAT = func(ctx context.Context) (string, error) {
		return iptables.Output(ctx, "-t", "nat", "-S", "PREROUTING")
	}
	iptablesListFORWARD = func(ctx context.Context) (string, error) {
		return iptables.Output(ctx, "-S", "FORWARD")
	}
	ipsetRun = func(ctx context.Context, args ...string) error {
		return runLogged(ctx, "ipset", args...)
	}
	ipsetOutput = func(ctx context.Context, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "ipset", args...).Output()
		return string(out), err
	}
	ipsetAddQuick = addOverNetlink
	ipsetPresent  = func() bool { return exec.Command("ipset", "-v").Run() == nil }
	// opkg.Install runs `opkg update` first (a stale index makes the install
	// fail as "not found") and turns a failure into a reason an operator can
	// act on instead of a bare exit status.
	opkgInstallIPSet = func(ctx context.Context) error { return opkg.Install(ctx, "ipset") }
)

// runLogged runs name with args and, on failure, folds the process's
// combined stdout+stderr into the returned error -- see the var block
// above for why a bare exec error isn't enough here.
func runLogged(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		if msg := bytes.TrimSpace(out); len(msg) > 0 {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// IPSetPresent reports whether `ipset` is runnable right now (no install
// attempt).
func IPSetPresent() bool { return ipsetPresent() }

// EnsureIPSetTool makes sure `ipset` is runnable, installing the Entware
// package if not. The enabling paths no longer call it: internal/featuredeps
// installs ipset in the same opkg run as the other tools adaptive routing
// needs (iptables, conntrack). Kept for a caller that needs only this one.
func EnsureIPSetTool(ctx context.Context) error {
	if ipsetPresent() {
		return nil
	}
	if err := opkgInstallIPSet(ctx); err != nil {
		return fmt.Errorf("installing ipset via opkg: %w", err)
	}
	if !ipsetPresent() {
		return fmt.Errorf("ipset still not runnable after opkg install")
	}
	return nil
}

// EnsureIPSet creates the named hash:net set if it doesn't already exist,
// with per-entry timeout support enabled (default 0 = an entry added
// without its own timeout never expires; AddIP can still give any
// individual entry a shorter one). hash:net (rather than hash:ip) is
// deliberate: it accepts a bare IP exactly as hash:ip would (stored as an
// implicit /32) *and* an arbitrary CIDR block in the same set, which is
// what lets the classifier's block-aggregation pass (ClrBlockPromote)
// redirect a whole subnet once enough of its individual addresses are
// confirmed, without a second set or a dataplane change of its own.
// "-exist" makes a repeat create a no-op instead of an error -- *when*
// the existing set's own create parameters match exactly; ipset(8) is
// explicit that a name collision with a *different* type is still a
// real error even with "-exist". That's not hypothetical here: any
// router that had adaptive routing on before this project switched the
// set from hash:ip to hash:net already has one under this exact name,
// so the plain create below fails deterministically on every such
// upgrade until something clears it -- confirmed live. On that failure,
// clear our own REDIRECT and QUIC-REJECT rules (an existing rule
// referencing the set is exactly what stops "ipset destroy" from working
// -- "in use by a kernel component") and destroy+recreate. The classifier
// must reconcile its own timers against the new membership afterwards.
//
// Membership itself is managed by AddIP/RemoveIP (the classifier's
// job), not here.
func EnsureIPSet(ctx context.Context, name string) error {
	unlock, err := lockRules(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return ensureIPSet(ctx, name)
}

// SetRevision changes when this process has possibly replaced or flushed
// the set. External changes are covered by the classifier's periodic check.
func SetRevision() uint64 { return setRevision.Load() }

var setRevision atomic.Uint64

func ensureIPSet(ctx context.Context, name string) error {
	create := func() error {
		return ipsetRun(ctx, "create", name, "hash:net", "timeout", "0", "-exist")
	}
	if err := create(); err != nil {
		// A temporary failure is not evidence that the live set has the
		// wrong type. Only migrate the old hash:ip layout.
		header, readErr := ipsetOutput(ctx, "list", name, "-terse")
		if readErr != nil || !strings.Contains("\n"+header+"\n", "\nType: hash:ip\n") {
			return fmt.Errorf("creating %s: %w", name, err)
		}
		if err := clearRedirect(ctx, name); err != nil {
			return err
		}
		if err := ipsetRun(ctx, "destroy", name); err != nil {
			return fmt.Errorf("removing stale %s: %w", name, err)
		}
		if err := create(); err != nil {
			return fmt.Errorf("recreating %s as hash:net (a stale hash:ip set from an older version?): %w", name, err)
		}
	}
	setRevision.Add(1)
	return nil
}

// AddIP adds ip -- a bare address or a CIDR block, hash:net accepts both
// -- to setName. ttl > 0 gives that entry a kernel-level expiry (ipset's
// own `timeout`, in whole seconds) so a crashed or killed classifier
// doesn't leave a redirect stuck on forever -- the classifier's own
// state (which this mirrors) is what decides *when*, but the kernel is
// the backstop if the classifier process itself never gets to run that
// decision again. ttl <= 0 adds with no per-entry timeout (the set's own
// default, set by EnsureIPSet). "-exist" makes adding an already-present
// entry a no-op instead of an error (this also refreshes that entry's
// timeout to the new value, ipset's own behavior).
func AddIP(ctx context.Context, setName, ip string, ttl time.Duration) error {
	if ipsetAddQuick(setName, ip, ttl) == nil {
		return nil
	}
	// Whatever the reason, the tool gets to try as well, and it can say what is wrong.
	args := []string{"add", setName, ip, "-exist"}
	if ttl > 0 {
		args = append(args, "timeout", strconv.Itoa(int(ttl/time.Second)))
	}
	return ipsetRun(ctx, args...)
}

// RemoveIP removes ip from setName. "-exist" makes removing an absent IP
// a no-op instead of an error.
func RemoveIP(ctx context.Context, setName, ip string) error {
	return ipsetRun(ctx, "del", setName, ip, "-exist")
}

// Flush empties setName without deleting the set itself.
func Flush(ctx context.Context, setName string) error {
	if err := ipsetRun(ctx, "flush", setName); err != nil {
		return err
	}
	setRevision.Add(1)
	return nil
}

// Member is one entry of the redirect set.
type Member struct {
	Addr       string        // a bare IPv4 address, or a CIDR network (a widened block)
	Left       time.Duration // time until the kernel drops it; meaningful only with HasTimeout
	HasTimeout bool          // false: the entry never expires
}

// MembersDetailed lists what is currently in setName, with how long each
// entry has left before the kernel drops it (the `timeout N` in `ipset
// list -output save` is the remaining time, not the original one).
func MembersDetailed(ctx context.Context, setName string) ([]Member, error) {
	out, err := ipsetOutput(ctx, "list", setName, "-output", "save")
	if err != nil {
		return nil, err
	}
	prefix := "add " + setName + " "
	var members []Member
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(line, prefix)
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		m := Member{Addr: fields[0]}
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "timeout" {
				// `timeout 0` is how ipset prints an element that never
				// expires (the kernel reports a real remaining time of
				// under a second as 1, precisely so that 0 stays
				// unambiguous). Seen on a real kernel: an AddIP without
				// a ttl comes back as "timeout 0".
				if n, err := strconv.Atoi(fields[i+1]); err == nil && n > 0 {
					m.Left, m.HasTimeout = time.Duration(n)*time.Second, true
				}
				break
			}
		}
		members = append(members, m)
	}
	return members, nil
}

// Members lists the addresses currently in setName (the element only --
// no timeout; use MembersDetailed for that).
func Members(ctx context.Context, setName string) ([]string, error) {
	ms, err := MembersDetailed(ctx, setName)
	if err != nil {
		return nil, err
	}
	addrs := make([]string, len(ms))
	for i, m := range ms {
		addrs[i] = m.Addr
	}
	return addrs, nil
}

// redirectComment tags the iptables rules this package manages -- the nat
// REDIRECTs and the filter REJECTs alike -- same idempotent-find/remove
// idea as keenetic.mssComment.
const redirectComment = "keenetic-xray-adaptive"

// RedirectOptions describes the rule set EnsureRedirect installs. For each
// LAN interface: a REDIRECT of TCP web traffic whose destination is in
// SetName to Port on this same host -- where the xray dokodemo-door
// inbound (internal/config.TransparentOptions, same Port) picks it up and,
// per that inbound's followRedirect setting, recovers the real destination
// and forwards to whatever outbound is currently live -- plus a REJECT of
// QUIC to the same destinations (see rejectSpecs).
type RedirectOptions struct {
	SetName       string   // destination ipset
	Port          int      // must match the xray Transparent inbound's port
	LANInterfaces []string // e.g. ["br0"]; at least one required
	// Check is run under the rules lock before any change. A delayed
	// reconcile must not undo a concurrent fail-open or disable.
	Check func() error
}

func (o RedirectOptions) validate() error {
	if o.SetName == "" {
		return fmt.Errorf("adaptiveroute: SetName required")
	}
	if o.Port <= 0 || o.Port > 65535 {
		return fmt.Errorf("adaptiveroute: bad port %d", o.Port)
	}
	if len(o.LANInterfaces) == 0 {
		return fmt.Errorf("adaptiveroute: at least one LAN interface required")
	}
	return nil
}

// redirectPorts are the (protocol, destination port) pairs the REDIRECT
// rule covers: web traffic only, and only TCP.
//
// Until 2026-09-16 there was no port match at all -- one rule per
// protocol, redirecting *everything* addressed to a member of the set.
// That turned every classifier mistake into a much larger one: a
// BitTorrent peer wrongly promoted (see internal/classifier's own
// promotableDst doc comment for how that happened by the batch) had not
// just its handshake but the entire torrent transfer pulled through the
// operator's VPN egress, on whatever high port the swarm used.
//
// Keeping the match here as well as in the classifier is deliberate
// defense in depth, and this file's own history is the argument for it:
// several separate paths write into this ipset, and today alone four
// separate bugs came from one of them forgetting a check the others
// made. A port-scoped REDIRECT bounds the blast radius of *any* wrong
// entry, whoever added it and whatever check they skipped.
//
// UDP 443 (QUIC) was in this list until 2026-10-25 and must not come
// back: REDIRECT cannot carry UDP into xray's dokodemo-door. For TCP the
// inbound recovers the real destination from the conntrack entry
// (SO_ORIGINAL_DST); for UDP it only has the IP_RECVORIGDSTADDR of the
// datagram it received, which after a REDIRECT is the router's own
// address and the redirect port -- confirmed with a netns bench and in
// xray's source. Every redirected QUIC datagram was forwarded through
// the tunnel to the router itself and silently died, and clients fell
// back to TCP only after their own QUIC timeout. QUIC is rejected
// instead, see rejectSpecs.
var redirectPorts = []struct {
	proto string
	port  int
}{
	{"tcp", 80},
	{"tcp", 443},
}

// redirectSpecs renders the match+target half of every rule opts wants --
// everything after `-t nat -A PREROUTING` -- one entry per (interface,
// protocol, port) triple, in a stable order.
func redirectSpecs(o RedirectOptions, withComment bool) [][]string {
	var specs [][]string
	for _, iface := range o.LANInterfaces {
		for _, p := range redirectPorts {
			spec := []string{
				"-i", iface, "-p", p.proto,
				"-m", "set", "--match-set", o.SetName, "dst",
				"--dport", strconv.Itoa(p.port),
			}
			if withComment {
				spec = append(spec, "-m", "comment", "--comment", redirectComment)
			}
			spec = append(spec, "-j", "REDIRECT", "--to-ports", strconv.Itoa(o.Port))
			specs = append(specs, spec)
		}
	}
	return specs
}

// rejectSpecs renders the QUIC rule opts wants -- everything after
// `-I FORWARD 1` in the filter table -- one entry per LAN interface: UDP
// 443 to a member of the set is answered with an ICMP port-unreachable
// and dropped.
//
// Reject, not drop: a client whose QUIC is dropped keeps retrying until
// its own timeout before it tries TCP, while an ICMP error makes the
// fallback immediate (browsers and the YouTube/Instagram apps treat it as
// "QUIC does not work here" and move to TCP, which the REDIRECT above
// carries). The same design is what Tachyon's disable_quic and KvasPro
// ship. It has to sit in filter/FORWARD: REJECT is not a valid target in
// nat/PREROUTING.
//
// Scoped exactly like the REDIRECT -- the same set, the same LAN
// interfaces -- because rejecting QUIC for traffic that actually goes
// direct would break QUIC that works. Inserted at position 1 so that no
// earlier ACCEPT (an ESTABLISHED,RELATED one, say) lets a flow through.
func rejectSpecs(o RedirectOptions, withComment bool) [][]string {
	var specs [][]string
	for _, iface := range o.LANInterfaces {
		spec := []string{
			"-i", iface, "-p", "udp",
			"-m", "set", "--match-set", o.SetName, "dst",
			"--dport", "443",
		}
		if withComment {
			spec = append(spec, "-m", "comment", "--comment", redirectComment)
		}
		spec = append(spec, "-j", "REJECT", "--reject-with", "icmp-port-unreachable")
		specs = append(specs, spec)
	}
	return specs
}

// rejectProblem remembers why the last EnsureRedirect could not install
// the QUIC REJECT rules ("" when it could, or has not tried yet) -- see
// QUICRejectProblem.
var rejectProblem struct {
	mu  sync.Mutex
	msg string
}

func setRejectProblem(msg string) {
	rejectProblem.mu.Lock()
	rejectProblem.msg = msg
	rejectProblem.mu.Unlock()
}

// QUICRejectProblem returns why the QUIC REJECT rules could not be
// installed on this router (typically an iptables build without the
// REJECT target), or "" when they were -- or EnsureRedirect has not run
// in this process yet. The TCP REDIRECT is unaffected either way: on
// such a router QUIC to promoted addresses behaves as it did before the
// rules existed (the client waits out its own timeout), nothing worse.
// RedirectInPlace consults this so the reconcile loop does not keep
// rebuilding rules that can never be installed.
func QUICRejectProblem() string {
	rejectProblem.mu.Lock()
	defer rejectProblem.mu.Unlock()
	return rejectProblem.msg
}

// EnsureRedirect ensures the ipset and installs opts' REDIRECT rules in nat/PREROUTING and the
// QUIC REJECT rules in filter/FORWARD, removing any stale copy of ours
// first (e.g. a different port, set, or interface list -- or the UDP 443
// REDIRECT older versions installed) -- same clear-then-add idempotency as
// keenetic.SetMSSClamp. Falls back to rules without the `comment` match
// if this iptables build doesn't have that module, same as MSS clamping.
//
// Only the REDIRECT is essential: a failure to install it is returned.
// The REJECT is best-effort (see QUICRejectProblem) -- a router that
// cannot do it keeps a working TCP redirect.
func EnsureRedirect(ctx context.Context, opts RedirectOptions) error {
	if err := opts.validate(); err != nil {
		return err
	}
	unlock, err := lockRules(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if opts.Check != nil {
		if err := opts.Check(); err != nil {
			return err
		}
	}
	if err := ensureIPSet(ctx, opts.SetName); err != nil {
		return fmt.Errorf("creating redirect set: %w", err)
	}
	if err := clearRedirect(ctx, opts.SetName); err != nil {
		return err
	}
	add := func(withComment bool) error {
		for _, spec := range redirectSpecs(opts, withComment) {
			args := append([]string{"-t", "nat", "-A", "PREROUTING"}, spec...)
			if err := iptablesRun(ctx, args...); err != nil {
				return err
			}
		}
		return nil
	}
	if add(true) != nil {
		if err := clearChain(ctx, opts.SetName, "PREROUTING"); err != nil {
			return err
		}
		if err := add(false); err != nil {
			return fmt.Errorf("adding REDIRECT rules (port %d): %w", opts.Port, err)
		}
	}
	ensureQUICReject(ctx, opts)
	return nil
}

// ensureQUICReject installs the QUIC REJECT rules (see rejectSpecs),
// recording in rejectProblem instead of returning an error: see
// EnsureRedirect for why a failure here must not fail the whole setup.
func ensureQUICReject(ctx context.Context, opts RedirectOptions) {
	add := func(withComment bool) error {
		for _, spec := range rejectSpecs(opts, withComment) {
			args := append([]string{"-I", "FORWARD", "1"}, spec...)
			if err := iptablesRun(ctx, args...); err != nil {
				return err
			}
		}
		return nil
	}
	err := add(true)
	if err != nil {
		if cleanErr := clearChain(ctx, opts.SetName, "FORWARD"); cleanErr != nil {
			setRejectProblem(cleanErr.Error())
			return
		}
		err = add(false)
	}
	if err != nil {
		err = errors.Join(err, clearChain(ctx, opts.SetName, "FORWARD"))
		setRejectProblem(err.Error())
		return
	}
	setRejectProblem("")
}

// RedirectInPlace reports whether every rule opts currently wants is live
// right now -- the reconcile loop's own drift check, same idea as
// keenetic.MSSClampInPlace. Matches by signature (interface + protocol +
// the exact ipset + REDIRECT + port), not full-line equality, so it
// doesn't care whether the comment match is present -- a config change
// goes through EnsureRedirect directly (always clears first), so this
// only needs to catch the firmware silently dropping what should still
// be there, not detect a stale *different* config on its own.
//
// The QUIC REJECT counts too, unless this process already found that the
// router cannot install it (QUICRejectProblem): then it is not drift,
// and demanding it would make the reconcile loop tear down and rebuild a
// working REDIRECT every two minutes for nothing.
func RedirectInPlace(ctx context.Context, opts RedirectOptions) bool {
	if opts.validate() != nil {
		return false
	}
	out, err := iptablesListNAT(ctx)
	if err != nil {
		return false
	}
	lines := strings.Split(out, "\n")
	matchSet := "--match-set " + opts.SetName + " dst"
	toPorts := "--to-ports " + strconv.Itoa(opts.Port)
	for _, iface := range opts.LANInterfaces {
		for _, p := range redirectPorts {
			if !anyLineHasAll(lines, "-A PREROUTING ", "-i "+iface+" ", "-p "+p.proto+" ", matchSet,
				"--dport "+strconv.Itoa(p.port), "-j REDIRECT", toPorts) {
				return false
			}
		}
	}
	// A UDP REDIRECT of ours is a leftover from before QUIC was rejected
	// (see redirectPorts): it is the black hole, so it counts as drift and
	// the next EnsureRedirect clears it.
	for _, line := range lines {
		if ownedRule(line, opts.SetName, "PREROUTING") != nil && strings.Contains(line, "-p udp") {
			return false
		}
	}
	if strings.Contains(QUICRejectProblem(), "No chain/target/match by that name") {
		return true
	}
	return QUICRejectInPlace(ctx, opts)
}

// QUICRejectInPlace reports whether the QUIC REJECT rule is live in
// filter/FORWARD for every LAN interface in opts -- on its own, for the
// status lines (diag, the bot) that want to show it apart from the
// REDIRECT.
func QUICRejectInPlace(ctx context.Context, opts RedirectOptions) bool {
	if opts.validate() != nil {
		return false
	}
	out, err := iptablesListFORWARD(ctx)
	if err != nil {
		return false
	}
	lines := strings.Split(out, "\n")
	matchSet := "--match-set " + opts.SetName + " dst"
	for _, iface := range opts.LANInterfaces {
		if !anyLineHasAll(lines, "-A FORWARD ", "-i "+iface+" ", "-p udp ", matchSet,
			"--dport 443", "-j REJECT") {
			return false
		}
	}
	return true
}

// anyLineHasAll reports whether some `iptables -S` line starts with
// prefix ("-A PREROUTING ", "-A FORWARD ") and contains every want.
func anyLineHasAll(lines []string, prefix string, want ...string) bool {
	for _, line := range lines {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		ok := true
		for _, w := range want {
			if !strings.Contains(line, w) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// ownedRule returns the arguments for deleting exactly one of our rules.
// Old installations may lack a comment and even the port match, but they
// always name our destination set. A similar rule or comment is not enough.
func ownedRule(line, set, chain string) []string {
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "-A" || fields[1] != chain {
		return nil
	}
	var matches, toPort bool
	var proto, target, port string
	for i := 2; i < len(fields); i++ {
		if i+1 == len(fields) {
			return nil
		}
		key, value := fields[i], fields[i+1]
		i++
		switch key {
		case "--match-set":
			if matches || value != set || i+1 >= len(fields) || fields[i+1] != "dst" {
				return nil
			}
			matches = true
			i++
		case "--comment":
			if value != redirectComment && value != strconv.Quote(redirectComment) {
				return nil
			}
			fields[i] = redirectComment
		case "-p":
			proto = value
		case "-j":
			target = value
		case "--dport":
			port = value
		case "--to-ports":
			toPort = true
		case "-i", "-m", "--reject-with":
		default:
			return nil
		}
	}
	if !matches {
		return nil
	}
	switch chain {
	case "PREROUTING":
		if target == "REDIRECT" && toPort && (proto == "tcp" || proto == "udp") {
			return fields[1:]
		}
	case "FORWARD":
		if target == "REJECT" && proto == "udp" && port == "443" {
			return fields[1:]
		}
	}
	return nil
}

// ClearRedirect removes this package's REDIRECT and QUIC REJECT rules.
func ClearRedirect(ctx context.Context) error {
	unlock, err := lockRules(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return clearRedirect(ctx, RedirectSetName)
}

func clearRedirect(ctx context.Context, name string) error {
	// Attempt both even if one of the tables is unavailable.
	return errors.Join(clearChain(ctx, name, "PREROUTING"), clearChain(ctx, name, "FORWARD"))
}

func clearChain(ctx context.Context, name, chain string) error {
	list, del := iptablesListFORWARD, []string{"-D"}
	if chain == "PREROUTING" {
		list, del = iptablesListNAT, []string{"-t", "nat", "-D"}
	}
	out, err := list(ctx)
	if err != nil {
		return fmt.Errorf("listing %s: %w", chain, err)
	}
	var errs []error
	deleted := false
	for line := range strings.SplitSeq(out, "\n") {
		if spec := ownedRule(line, name, chain); spec != nil {
			if err := iptablesRun(ctx, append(del, spec...)...); err != nil {
				errs = append(errs, fmt.Errorf("deleting %s rule: %w", chain, err))
			}
			deleted = true
		}
	}
	if !deleted || len(errs) != 0 {
		return errors.Join(errs...)
	}
	out, err = list(ctx)
	if err != nil {
		return fmt.Errorf("verifying %s: %w", chain, err)
	}
	for line := range strings.SplitSeq(out, "\n") {
		if ownedRule(line, name, chain) != nil {
			return fmt.Errorf("rule for %s still present in %s", name, chain)
		}
	}
	return nil
}
