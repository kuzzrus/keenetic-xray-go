package classifier

import (
	"net"
	"strconv"
	"time"
)

// ActionKind is what one Action asks an external caller to do.
type ActionKind int

const (
	// ActionAddIP: add IP to the redirect ipset (internal/adaptiveroute),
	// with the given TTL (0 = no per-entry expiry).
	ActionAddIP ActionKind = iota
	// ActionRemoveIP: remove IP from the redirect ipset.
	ActionRemoveIP
	// ActionDeleteConntrack: delete Flow's own conntrack entry (internal/
	// keenetic) so a fresh connection attempt goes through the just-
	// changed routing decision -- an already-established flow doesn't
	// retroactively move when the ipset changes underneath it.
	ActionDeleteConntrack
	// ActionDeleteConntrackDst: delete every conntrack entry heading to IP
	// (an address, or a CIDR for a promoted block). The operator excluded
	// it, so connections already caught in the redirect must not linger --
	// the next attempt has to go direct.
	ActionDeleteConntrackDst
	// ActionCheckDirect: try to reach IP past the tunnel, on Flow's port and
	// under Name, and hand the outcome to ClrChecked.
	ActionCheckDirect
	// ActionRemember and ActionForget: Name is one of State.KnownNames now, or
	// not any more. For the log.
	ActionRemember
	ActionForget
)

// Action is one external effect a classification pass wants applied.
// The classifier itself is pure -- it only decides, mutating State in
// memory; internal/adaptiveroute (ipset) and internal/keenetic
// (conntrack -D) are what actually carry an Action out. Kept out of
// this package on purpose so ClrFast/ClrSoft/ClrJudge are testable with
// nothing but constructed Flows, no fake exec layer needed at all.
type Action struct {
	Kind ActionKind
	IP   string        // ActionAddIP / ActionRemoveIP
	TTL  time.Duration // ActionAddIP only
	// Flow identifies exactly which conntrack entry to tear down for an
	// ActionDeleteConntrack. On the ActionAddIP of a probation it is the
	// flow that tripped the promotion -- informational, for the log and the
	// list screen (which LAN client, which port); nothing acts on it there.
	Flow Flow
	// Tier and Reason say where an ActionAddIP puts the address and why
	// (Reason also on ActionRemoveIP). For logs and the list screen only --
	// the dataplane treats every tier alike.
	Tier   Tier
	Reason string
	// Name is the host name behind it, as far as a check needed one or has
	// found one out. NameSure says that it is that of the site Flow was made to
	// reach, and not just one that was seen at the same address.
	Name     string
	NameSure bool
}

// Tier is which stage of the pipeline an ActionAddIP puts an address in.
type Tier string

const (
	// TierProbation: provisional. Redirected for cfg.TestTTL while ClrJudge
	// decides whether it actually helped; with no verdict it just lapses.
	TierProbation Tier = "probation"
	// TierConfirmed: judged good. Redirected for cfg.OKTTL.
	TierConfirmed Tier = "confirmed"
	// TierBlock: a whole network widened by ClrBlockPromote.
	TierBlock Tier = "block"
	// TierNamed: redirected for cfg.ProvenTTL because it is an address of a known
	// name. Nobody has connected to it yet; then it is TierProbation.
	TierNamed Tier = "named"
)

// Why an Action happened, in the words the log and the list screen use.
const (
	ReasonFirstSYN      = "first-syn"       // ClrFast: nothing came back to the first SYN, and the router can check why
	ReasonSilentSYN     = "silent-syn"      // ClrFast: a SYN retried, nothing came back
	ReasonClosedNoReply = "closed-no-reply" // ClrFast: the request was answered with a reset
	ReasonTCPStall      = "tcp-stall"       // ClrSoft: an established flow sent data and got ~nothing
	ReasonLateStall     = "late-stall"      // ClrSoft: replies stopped mid-flow, seen twice
	ReasonJudgedGood    = "judged-good"     // ClrJudge: data came back through the tunnel
	ReasonJudgedFailed  = "judged-failed"   // ClrJudge: none did
	ReasonOKFailed      = "ok-failed"       // ClrJudge: a confirmed address stopped answering
	ReasonOKRefresh     = "ok-refresh"      // ClrJudge: still answering near expiry, TTL extended
	ReasonBlockWiden    = "block-widen"     // ClrBlockPromote
	ReasonExcluded      = "excluded"        // ClrPurgeExcluded: the operator excluded it
	ReasonFrozen        = "frozen"          // ClrChecked: connections to it get stuck after the first packets
	ReasonProven        = "proven"          // ClrChecked: on probation, and the direct path is of no use
	ReasonWorksDirectly = "works-directly"  // ClrChecked: the direct path is fine
	ReasonKnownName     = "known-name"      // ClrNamed: the site is known to be blocked

	// ReasonQUICNoReply is no longer given to anything (see ClrFast); kept for
	// what an agent of an older version still reports.
	ReasonQUICNoReply = "quic-no-reply"
)

// promoteTest is upstream's promote_test (src/classifier.c): move dst
// into the "test" tier (provisionally routed; ClrJudge decides later
// whether it actually helped) and tear down the triggering flow's own
// conntrack entry so a fresh connection goes through the now-redirected
// path. reason is which detector fired (one of the Reason* constants). sure is
// false when an outage would have looked the same: such an address goes on
// probation just as well, but takes more to get confirmed (State.doubted).
func promoteTest(cfg *Config, state *State, f directConn, now time.Time, reason string, sure bool) []Action {
	i := protoIndex(f.L4Proto == 17)
	state.Test[i].add(f.Dst, now, cfg.TestTTL)
	state.Watch[i].remove(f.Dst)
	last := state.doubts[f.Dst]
	// Two lost SYNs are no better than one, see ClrFast. And a connection that
	// was there before the tunnel answered is not the client trying again: its
	// conntrack entry could not be deleted (State.tear), or it is another one
	// caught in the same stall, and it goes on asking into the same silence
	// when the probation is over. That is the first time still.
	//
	// "Before the tunnel answered" is before its first answer of that
	// probation, not its last: what was opened through the tunnel then may go
	// on answering for as long as a download takes (stillHelps), and every
	// connection the client tried directly meanwhile would be older than that.
	again := !last.helped.IsZero() && reason != ReasonFirstSYN && f.first.After(last.answer)
	d := doubt{begun: now, unsure: !sure, helped: last.helped, answer: last.answer, again: again}
	if cfg.WANAddr != "" && f.RDst == cfg.WANAddr { // or it says nothing about the direct path
		d.name = sureName(cfg, f)
	}
	state.doubts[f.Dst] = d
	state.accuse(cfg, f, reason, now)
	return []Action{
		{Kind: ActionAddIP, IP: f.Dst, TTL: cfg.TestTTL, Flow: f.Flow, Tier: TierProbation, Reason: reason},
		state.tear(f.Flow),
	}
}

// ClrFast started as upstream's clr_fast (src/classifier.c): a SYN repeated
// into silence, or a request answered with a reset, is suspicious enough on its
// own to try the tunnel at once. Connections already in the tunnel are left out,
// here and in ClrSoft: how they fare says nothing about the direct path.
//
// Two of upstream's rules turned out to describe healthy traffic, both measured
// on a live router (2026-12-27; docs/HANDOFF-susanin.md has the numbers):
//
//   - "Closed with at most two replies" is any connection its own client
//     cancelled, which browsers and apps do all the time to the losers of a
//     race. See resetUnanswered for what is left of it.
//   - "Three QUIC packets and no reply" is every QUIC handshake for the length
//     of one round trip. Dropped altogether rather than made to look twice: a
//     dead QUIC path says nothing about TCP, the only thing the tunnel carries
//     (see internal/adaptiveroute), and a client whose QUIC goes nowhere is
//     already trying TCP. If that is blocked too, the TCP rules see it.
//
// Where the router can check the direct path itself, it does not wait for the SYN
// to be repeated: that happens after a second, the next time two seconds later,
// and only the one after the redirect goes into the tunnel. One SYN is thin
// evidence -- it may have been lost, or the server be far away -- so such an
// address is never confirmed on the strength of it (sure is false), the check may
// clear it as often as it likes, and State.hasty keeps count of the mistakes.
func ClrFast(cfg *Config, state *State, flows []Flow, now time.Time) []Action {
	state.look(cfg, flows, now)
	actions := stragglers(cfg, state, now)
	for _, f := range state.direct.seen {
		if f.L4Proto != 6 || isExcludedDst(cfg, f.Dst) {
			continue
		}
		reason, sure := "", false
		switch {
		case f.TCPState == "SYN_SENT" && f.RP == 0:
			// The latest SYN has to have had its time as well: this look may
			// have caught it on its way.
			if !f.due(cfg, now).Equal(f.sent) || f.abandoned(cfg, now) {
				continue
			}
			if f.OP >= uint64(cfg.FastSynMinOp) {
				reason, sure = ReasonSilentSYN, state.witnessed(cfg, f)
			} else if checkable(cfg, f.Flow) && !f.first.Equal(state.resumed) { // or it may be minutes old
				reason = ReasonFirstSYN
			}
		case resetUnanswered(f.Flow):
			reason, sure = ReasonClosedNoReply, true
		}
		if reason == "" || !candidateOK(state, f.Dst, now) || excludedSite(cfg, f) || (reason == ReasonFirstSYN && !state.hasty.may(now)) {
			continue
		}
		actions = append(actions, promoteTest(cfg, state, f, now, reason, sure)...)
	}
	return actions
}

// haste limits how often a single SYN is enough. If that turns out to be wrong
// several times in a row, the line is slow or loses packets, and the second SYN is
// waited for again for a while. And a program that calls on hundreds of addresses
// without waiting for any of them must not put them all into the redirect set.
type haste struct {
	booked time.Time // each one takes a place for hastyEvery, and there are maxHasty of them
	wrong  int       // since the latest one that was right, or for an hour
	since  time.Time // the first of the wrong ones
	pause
}

const (
	maxHasty   = 30
	hastyEvery = 2 * time.Second
	maxWrong   = 3
)

var pauseHasty = []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour}

// may reports whether one more address may go on probation for a single SYN, and
// counts it if so.
func (h *haste) may(now time.Time) bool {
	booked := later(h.booked, now).Add(hastyEvery)
	if now.Before(h.until) || booked.Sub(now) > maxHasty*hastyEvery {
		return false
	}
	h.booked = booked
	return true
}

// learn takes in what a check has found out about one of them.
func (h *haste) learn(right bool, now time.Time) {
	if right {
		h.wrong, h.pause = 0, pause{}
		return
	}
	if h.wrong == 0 || now.Sub(h.since) > time.Hour {
		h.wrong, h.since = 0, now
	}
	if h.wrong++; h.wrong >= maxWrong {
		h.wrong, h.pause = 0, h.longer(pauseHasty, now)
	}
}

func flowKey(f Flow) string {
	return f.Proto + "|" + f.Src + "|" + strconv.FormatUint(uint64(f.SPort), 10) +
		"|" + f.Dst + "|" + strconv.FormatUint(uint64(f.DPort), 10)
}

// ClrSoft mirrors upstream's clr_soft (src/classifier.c). Two distinct
// signals: an established TCP flow that sent real data and got
// essentially nothing back across two looks is promoted (TCP-STALL); one
// that's still actively sending AND has gotten *some* reply, but whose
// reply side suddenly goes quiet for roughly a full watch window, gets
// the two-observation late-stall treatment (the DPI-throttle-after-
// initial-response pattern -- see the classifier's package doc comment
// and docs/HANDOFF-susanin.md for why this matters for YouTube/
// Instagram specifically). UDP has the second one only, for QUIC.
func ClrSoft(cfg *Config, state *State, flows []Flow, now time.Time) []Action {
	var actions []Action
	state.look(cfg, flows, now)
	for _, f := range state.direct.seen {
		tcp := f.L4Proto == 6
		if (tcp && f.TCPState != "ESTABLISHED") || isExcludedDst(cfg, f.Dst) {
			continue
		}
		switch {
		case tcp && f.OP >= 5 && f.OB >= 1000 && f.RP <= 2 && silent(f.Flow):
			if f.unanswered(cfg, now) && candidateOK(state, f.Dst, now) && !excludedSite(cfg, f) {
				sure := state.accepted(cfg, f, now) || state.witnessed(cfg, f)
				actions = append(actions, promoteTest(cfg, state, f, now, ReasonTCPStall, sure)...)
			}
		case f.OP >= 8 && f.RP > 0:
			actions = append(actions, lateStall(cfg, state, f, now)...)
		}
	}
	return actions
}

// lateStall is the watch-then-confirm half of ClrSoft, for a connection that
// was being answered and is not any more. The first look at one that has sent
// something and got nothing back starts a watch on its destination. That alone
// means little: the packet may have been an ACK, which nobody answers, or its
// reply still on the way. But if the client is still sending towards the end of
// the watch, and that goes unanswered for a whole look as well, it is a stall.
// (Upstream took a second look like the first one for it, so a healthy
// connection caught twice in mid-question was enough.)
func lateStall(cfg *Config, state *State, c directConn, now time.Time) []Action {
	if c.first.Equal(now) {
		return nil // nothing to compare with yet
	}
	watch := state.Watch[protoIndex(c.L4Proto == 17)]
	if c.got.Equal(now) {
		// AR-04: replies resumed -- drop any pending watch entry now, on
		// direct evidence, instead of leaving it to expire on its own
		// WatchTTL. Otherwise a later, unrelated stall to the same dst
		// arriving inside that window would be mistaken for the second half
		// of this one -- promoting off one fresh sample instead of the two
		// genuinely independent ones the watch mechanism exists to require.
		watch.remove(c.Dst)
		return nil
	}
	if !candidateOK(state, c.Dst, now) {
		return nil
	}
	ends := watch.at(c.Dst, now)
	if ends.IsZero() {
		if c.sent.Equal(now) {
			watch.add(c.Dst, now, cfg.WatchTTL)
		}
		return nil
	}
	if c.due(cfg, now).Before(ends.Add(-cfg.WatchRetryBelow)) || c.abandoned(cfg, now) || excludedSite(cfg, c) {
		return nil
	}
	// A QUIC connection that falls silent is the weakest of all this: servers
	// drop such a connection whenever they like, and the one check that could
	// clear the address cannot, because a TCP connection of ours that works
	// says nothing about QUIC (check.disproved). A site that nothing was wrong
	// with, whose QUIC kept quiet for five seconds once, stayed in the tunnel
	// for the six hours of a confirmation. So it is never sure, witness or
	// none: the tunnel has to help on two probations in a row (State.doubted),
	// as after an outage. A filter that really drops the QUIC of a site does
	// it again the next time the browser tries.
	sure := state.witnessed(cfg, c) && c.L4Proto == 6
	return promoteTest(cfg, state, c, now, ReasonLateStall, sure)
}

// ClrJudge decides what became of the addresses in the redirect set: whether
// the tunnel helped one on probation (confirm it, or drop it to cooldown), and
// whether a confirmed one still works (extend its TTL near expiry, or drop it).
//
// Only what came back through the tunnel counts. Upstream's clr_judge, and this
// port until 2026-12-27, took two reply packets for a success. But the replies
// to a redirected connection come from our own xray, which accepts every
// connection and acknowledges every request on the spot, whether or not
// anything behind it ever answers: dead servers got confirmed for hours, and
// nothing was ever judged failed. So:
//
//   - only connections that went through the tunnel are looked at (viaTunnel).
//     A direct one to the same address, including the very one that put it on
//     probation (AR-01), proves nothing about the tunnel;
//   - good means that data arrived since the previous look;
//   - failed means that connections which had asked for something were kept
//     waiting, for cfg.AnswerWait in all, while others got their answers.
//
// A destination gets one verdict per look however many connections it has, and
// an answer to any of them wins (AR-02): the redirect set is keyed by address
// alone, so the verdict is about the address, not about one of its ports. Nor
// does it matter which protocol put it on probation: QUIC to a redirected
// address is refused (internal/adaptiveroute), so either way TCP is what the
// tunnel has to carry.
//
// A failed address only leaves the redirect set. Its connections still waiting
// in the tunnel are not torn down the way promoteTest tears down a direct one:
// without the conntrack entry nothing xray says about them, not even that it
// has given up, would reach the client any more.
func ClrJudge(cfg *Config, state *State, flows []Flow, now time.Time) []Action {
	var actions []Action
	state.look(cfg, flows, now)
	for _, n := range state.tunnel.news {
		switch i, tier := state.tierOf(n.dst, now); tier {
		case TierProbation:
			actions = append(actions, state.used(cfg, n, now)...)
			actions = append(actions, judgeTest(cfg, state, i, n, now)...)
		case TierConfirmed:
			actions = append(actions, judgeOK(cfg, state, i, n, now)...)
		default:
			if n.answered {
				state.stillHelps(n.dst, now)
			}
		}
	}
	for dst := range state.tunnel.waits {
		if _, tier := state.tierOf(dst, now); tier == "" {
			delete(state.tunnel.waits, dst)
		}
	}
	return actions
}

// judgeTest judges an address on probation. An answer that may mean no more than
// the end of an outage has to come twice (State.doubted), and while the direct
// path is being checked (ClrCheck) no answer is enough: it would come from a site
// that needs no tunnel just as well. A failure while the tunnel answered nobody
// else either may be the tunnel's own, and earns the short cooldown only.
func judgeTest(cfg *Config, state *State, i int, n tunnelNews, now time.Time) []Action {
	if n.answered {
		if state.awaited(n.dst, now) {
			state.helped(n.dst, now)
			return nil
		}
		if state.doubted(n.dst, now) {
			return nil
		}
		return state.confirm(cfg, i, n.dst, now)
	}

	w := state.waited(cfg, n.dst, now)
	if w.total < cfg.AnswerWait {
		return nil
	}
	cooldown := cfg.CooldownTTL
	if w.unproven(cfg) {
		cooldown = cfg.CooldownOKTTL
	}
	state.drop(n.dst)
	state.Cooldown[i].add(n.dst, now, cooldown)
	return []Action{{Kind: ActionRemoveIP, IP: n.dst, Reason: ReasonJudgedFailed}}
}

// confirm moves dst from probation to the confirmed ones, and remembers the site.
// Not if it was the site that has brought dst here: that would be going round in
// circles. Nor if a check has found dst working lately: only the clients have
// trouble with it then, and a check would go on to clear every new address.
func (s *State) confirm(cfg *Config, i int, dst string, now time.Time) []Action {
	d, c := s.doubts[dst], s.checks[dst]
	s.drop(dst)
	s.OK[i].add(dst, now, cfg.OKTTL)
	s.OKSince[i][dst] = now // AR-05: see judgeOK's own doc comment
	name := c.name
	if name == "" {
		name = d.name
	}
	actions := []Action{{Kind: ActionAddIP, IP: dst, TTL: cfg.OKTTL, Tier: TierConfirmed, Reason: ReasonJudgedGood, Name: name}}
	if !d.byName && now.Sub(c.cleared) >= clearedFor {
		actions = append(actions, s.learn(cfg, d.name, now)...)
	}
	return actions
}

// judgeOK judges a confirmed address. It is dropped only for silence that the
// tunnel was provably not responsible for (tunnelWait.proven): an outage must
// not cost the addresses that were confirmed before it.
//
// The refresh is capped by maxOKLifetime
// (AR-05): without it, a destination whose block was later lifted -- or
// that was never really blocked, just caught a transient false positive
// -- would stay routed through the tunnel forever. OKRefreshBelow's own
// window means any answer within the last stretch of an entry's
// TTL extends it straight back out to a full new one, so a destination
// with even occasional regular use in practice never reaches its own
// expiry to get a chance at being tried DIRECT again. Once the cap
// trips, judgeOK simply stops refreshing and lets the entry lapse on its
// existing (already-granted) TTL on schedule: no early eviction, nothing
// an operator would notice under normal use. If it's genuinely still
// blocked, ClrFast/ClrSoft detect and re-promote it the same way they did
// the first time, typically within one soft_interval of the next real
// connection attempt. A check that finds the direct path still useless
// (ClrChecked) makes all that unnecessary and starts the clock anew.
func judgeOK(cfg *Config, state *State, i int, n tunnelNews, now time.Time) []Action {
	if !n.answered {
		if w := state.waited(cfg, n.dst, now); w.proven < cfg.OKAnswerWait {
			return nil
		}
		state.drop(n.dst)
		state.Cooldown[i].add(n.dst, now, cfg.CooldownOKTTL)
		return []Action{{Kind: ActionRemoveIP, IP: n.dst, Reason: ReasonOKFailed}}
	}

	delete(state.tunnel.waits, n.dst)
	if state.OK[i].at(n.dst, now).Sub(now) > cfg.OKRefreshBelow {
		return nil
	}
	since, tracked := state.OKSince[i][n.dst]
	if !tracked {
		// Entry predates this fix, or was loaded from disk
		// (OKSince isn't persisted) -- start its clock now
		// rather than treating it as already-expired.
		since = now
		state.OKSince[i][n.dst] = since
	}
	if now.Sub(since) >= maxOKLifetime(cfg) {
		return nil
	}
	state.OK[i].add(n.dst, now, cfg.OKTTL)
	return []Action{{Kind: ActionAddIP, IP: n.dst, TTL: cfg.OKTTL, Tier: TierConfirmed, Reason: ReasonOKRefresh}}
}

// maxOKLifetimeMultiple sets how many OKTTL cycles a single OK-tier
// entry may be refreshed through before judgeOK stops extending it (see
// its own doc comment, AR-05). Tied to cfg.OKTTL rather than a fixed
// duration so the cap still respects the operator's own chosen trust
// window: the bot's own OKTTL buttons run 6/12/18/24h, so the default
// multiplier below caps total lifetime at 1-4 days depending on that
// choice, comfortably longer than any single normal refresh cycle.
const maxOKLifetimeMultiple = 4

func maxOKLifetime(cfg *Config) time.Duration {
	return maxOKLifetimeMultiple * cfg.OKTTL
}

// ClrBlockPromote has no upstream equivalent. A large CDN (Facebook/
// Instagram, Netflix, ...) serves one logical service from dozens of
// addresses that rotate faster than per-flow FAST/SOFT/JUDGE can
// individually confirm each of them -- confirmed live on hardware: by
// the time one address earns its own OK promotion, a retry has often
// already moved on to a sibling address nothing has flagged yet. This
// pass looks only at state.OK (individually *confirmed*, not merely
// provisional state.Test -- promoting a whole subnet off unverified
// signals would risk pulling unrelated same-subnet traffic through the
// tunnel for nothing) grouped by their containing cfg.BlockCIDRBits-bit
// network, and once cfg.BlockThreshold distinct confirmed addresses
// share one network, redirects that network wholesale instead of
// waiting for every remaining address in it to each earn its own.
//
// A promoted block is deliberately much simpler than a single address:
// no JUDGE-style verify/fail path of its own, just a flat cfg.BlockTTL
// that this same pass re-justifies from scratch on every call (still
// >= threshold confirmed addresses inside it -> refreshed for another
// BlockTTL; otherwise left alone to expire, both in state.Blocks and,
// via the matching kernel-level ipset timeout, in the dataplane too --
// see internal/adaptiveroute.AddIP). state.Blocks[i].has is what keeps
// an already-current block from producing a new Action (and a new log
// line) on every single tick.
//
// cfg.BlockCIDRBits is a blind guess -- a fixed width applied everywhere
// with no idea whether a given provider's real allocation is wider or
// narrower. Before finalizing a threshold-crossing block, this pass
// gives cfg.KnownRangeLookup (if set) one confirmed address from it: a
// match there is a real, known boundary rather than a guess, and that
// wider range is what actually gets promoted and recorded -- one large
// provider's whole allocation redirected from a single /24's worth of
// confirmed evidence, instead of leaving its other /24s to each cross
// the threshold on their own later. Two independently-crossing naive
// blocks that resolve to the same known range simply converge on one
// promotion: the second one's state.Blocks[i].has check (keyed by the
// resolved range, not the naive block) finds it already current. A
// match wider than cfg.KnownRangeMinPrefixBits is treated as no match
// at all -- see that field's own doc comment for why a "known" range
// isn't automatically a safe one to redirect wholesale.
//
// cfg.BlockThreshold <= 0 disables this pass outright -- the zero Config
// would otherwise "promote" every OK address into its own /24 block
// immediately, which is never what an unconfigured Config should do.
func ClrBlockPromote(cfg *Config, state *State, now time.Time) []Action {
	if cfg.BlockThreshold <= 0 || cfg.BlockCIDRBits <= 0 {
		return nil
	}
	var actions []Action
	for i := 0; i < 2; i++ {
		counts := map[string]int{}
		sample := map[string]string{} // naive block -> one confirmed address inside it, for KnownRangeLookup
		for addr, exp := range state.OK[i] {
			if !exp.After(now) {
				continue
			}
			block, ok := containingBlock(addr, cfg.BlockCIDRBits)
			if !ok {
				continue
			}
			counts[block]++
			// The same one every time: a map hands them out in no order, and
			// where a known range ends inside the block, which range it got
			// widened to used to be a matter of chance.
			if first, seen := sample[block]; !seen || addr < first {
				sample[block] = addr
			}
		}
		for block, n := range counts {
			if n < cfg.BlockThreshold {
				continue
			}
			promoted := block
			if cfg.KnownRangeLookup != nil {
				if known, ok := cfg.KnownRangeLookup(sample[block]); ok && knownRangeAcceptable(known, cfg.KnownRangeMinPrefixBits) {
					promoted = known
				}
			}
			// A promoted block is a single ipset entry covering every
			// address inside it, and the REDIRECT rule matches all of
			// them -- so an excluded range anywhere in it rides along,
			// with the per-flow veto never consulted. See
			// ExcludedRangeOverlap. Narrow back to the naive block
			// first: a KnownRangeLookup match is far wider and much
			// likelier to straddle a boundary, and the naive block is
			// often clean when the wide one is not. Give up on widening
			// only when that is tainted too. Either way the confirmed
			// addresses that drove the count keep the individual
			// promotions they already earned -- only the widening is
			// lost, which is the correct trade: widening is an
			// optimization, redirecting Russian traffic is a defect.
			if promoted != block && isExcludedBlock(cfg, promoted) {
				promoted = block
			}
			if isExcludedBlock(cfg, promoted) {
				continue
			}
			if state.Blocks[i].has(promoted, now) {
				continue
			}
			state.Blocks[i].add(promoted, now, cfg.BlockTTL)
			actions = append(actions, Action{Kind: ActionAddIP, IP: promoted, TTL: cfg.BlockTTL, Tier: TierBlock, Reason: ReasonBlockWiden})
		}
	}
	return actions
}

// ClrPurgeExcluded is the "take it back" half of the operator's exclusion
// list (Config.UserExcluded / UserExcludedOverlap). The gates in ClrFast,
// ClrSoft and ClrBlockPromote only stop new entries; this removes what the
// list now covers from the classification state -- an address excluded while
// it was on probation, confirmed, on watch or in cooldown, and a promoted
// block that overlaps an excluded range -- and for every one that was live in
// the redirect set asks for it to be removed and for the connections already
// caught in it to be torn down, so the next attempt goes direct.
//
// Not a per-tick pass: the caller runs it when the list changed (and once at
// start, to enforce a list that was edited while the daemon was down). Only
// the operator's list is swept -- the Russian-range veto is a classification
// gate and never took entries back, which this does not change.
func ClrPurgeExcluded(cfg *Config, state *State, now time.Time) []Action {
	if cfg.UserExcluded == nil && cfg.UserExcludedOverlap == nil && cfg.UserExcludedName == nil {
		return nil
	}
	var actions []Action
	for name := range state.names {
		if excludedName(cfg, name) {
			actions = append(actions, state.forget(name, ReasonExcluded)...)
		}
	}
	// siteExcluded: an address goes with its site, if that is known.
	siteExcluded := func(addr string) bool {
		if c := state.checks[addr]; c.nameSure && excludedName(cfg, c.name) {
			return true
		}
		return excludedName(cfg, state.doubts[addr].name)
	}
	done := map[string]bool{}
	take := func(entry string) {
		if done[entry] {
			return
		}
		done[entry] = true
		actions = append(actions,
			Action{Kind: ActionRemoveIP, IP: entry, Reason: ReasonExcluded},
			Action{Kind: ActionDeleteConntrackDst, IP: entry, Reason: ReasonExcluded})
	}
	for i := 0; i < 2; i++ {
		// Watch and Cooldown entries were never in the ipset: drop them so
		// the address is not half-remembered, but there is nothing to remove.
		for _, set := range []ttlSet{state.Watch[i], state.Cooldown[i]} {
			for addr := range set {
				if userExcludedDst(cfg, addr) {
					delete(set, addr)
				}
			}
		}
		for _, set := range []ttlSet{state.Test[i], state.OK[i]} {
			for addr := range set {
				if !userExcludedDst(cfg, addr) && !siteExcluded(addr) {
					continue
				}
				if set.has(addr, now) {
					take(addr)
				}
				delete(set, addr)
				delete(state.OKSince[i], addr)
			}
		}
		for block := range state.Blocks[i] {
			if !userExcludedBlock(cfg, block) {
				continue
			}
			if state.Blocks[i].has(block, now) {
				take(block)
			}
			delete(state.Blocks[i], block)
		}
	}
	for addr := range state.checks {
		if userExcludedDst(cfg, addr) || siteExcluded(addr) {
			delete(state.checks, addr)
		}
	}
	return actions
}

// knownRangeAcceptable reports whether cidr (a KnownRangeLookup match)
// is narrow enough for ClrBlockPromote to actually use: its prefix must
// be at least minBits long (i.e. the network no wider than a /minBits),
// or minBits <= 0 (the cap disabled). See KnownRangeMinPrefixBits' own
// doc comment for why this cap exists at all. An unparseable cidr is
// rejected outright -- shouldn't happen for a well-formed
// KnownRangeLookup, but this package treats external input defensively
// throughout (see containingBlock).
func knownRangeAcceptable(cidr string, minBits int) bool {
	if minBits <= 0 {
		return true
	}
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	ones, _ := n.Mask.Size()
	return ones >= minBits
}

// containingBlock returns addr's containing IPv4 network at bits prefix
// length, in CIDR string form (e.g. "31.13.72.0/24"). ok is false for an
// unparseable or non-IPv4 addr -- shouldn't happen, Flow.Dst always comes
// from the kernel's own conntrack table, but this package treats that
// the same way isPrivateDst does rather than risk a panic on it.
func containingBlock(addr string, bits int) (block string, ok bool) {
	ip := net.ParseIP(addr)
	if ip == nil {
		return "", false
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", false
	}
	mask := net.CIDRMask(bits, 32)
	return (&net.IPNet{IP: v4.Mask(mask), Mask: mask}).String(), true
}
