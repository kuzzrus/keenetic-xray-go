package classifier

import (
	"math"
	"sort"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/directpath"
)

// The router can also try the direct path itself (internal/directpath), and
// learn what no connection of a client's shows. This file decides which
// addresses are worth it and what follows from the answers; the connecting is
// somebody else's job, as with every Action.

const (
	// freezeLimit is the most replies that conntrack can have counted for a
	// connection that got frozen: 25, and the handshake. The filters that go by
	// the name and let the first packets through cut it off long before that.
	freezeLimit = 27

	// stuckFor is how long a connection that fell silent stays worth a check. It
	// may have to wait for its turn; much later it is only an idle one that was
	// not worth it the last time either.
	stuckFor = 30 * time.Second

	// holdVerdict is how long ClrJudge waits for the check of an address that
	// the tunnel has already helped.
	holdVerdict = 15 * time.Second

	// checkLost: a check that has not been heard of for this long never will be.
	checkLost = time.Minute

	// clearedFor: if an address that a check has cleared is accused again within
	// this time, there is something about the clients' connections that ours do
	// not have. No other check clears it then, and the tunnel has to show
	// whether it helps. A single SYN is too little to conclude that from, see
	// ClrFast, and of an address that is there for its name nobody has complained.
	clearedFor = 24 * time.Hour
)

// After a check that changed nothing, the next one has to wait: the more of them
// in a row, the longer.
var (
	pauseWorks     = []time.Duration{time.Hour, 6 * time.Hour, 24 * time.Hour}
	pauseUnclear   = []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour}
	pauseProbation = []time.Duration{15 * time.Second, 15 * time.Second, time.Hour}
)

// CheckResult is the answer to an ActionCheckDirect.
type CheckResult struct {
	Asked Action
	Got   directpath.Result
}

// checkRun is a check under way.
type checkRun struct {
	since time.Time
	// witnessed: somebody was being answered while it still had an attempt to
	// connect to make, so there was a way to the internet for that one.
	witnessed bool
}

// An answer that a look shows may have come at any time since the look before,
// and the last attempt to connect is made after three seconds.
const (
	witnessFrom  = time.Second
	witnessUntil = 2500 * time.Millisecond
)

// check is what State knows about the direct path to an address that has been
// accused of something.
type check struct {
	reason   string // what it is, or was, accused of
	flow     Flow   // the connection that did it
	name     string // the host name to check it under, "" when none is known
	nameSure bool   // it is that of the site that flow was made to reach
	pause
	cleared time.Time // when a check last took the address out of the redirect set
}

// site is one host name at one port of an address, or "" for the names that are
// not known. What a check finds of one says little about the others: filters go
// by the name, and so do the exemptions from the freeze.
type site struct {
	addr string
	port uint
	name string
}

func siteOf(a Action) site {
	at := site{addr: a.IP, port: a.Flow.DPort}
	if a.NameSure {
		at.name = a.Name
	}
	return at
}

// pause is what the next check has to wait for.
type pause struct {
	until time.Time
	same  int // how many checks in a row have changed nothing
}

func (p pause) longer(steps []time.Duration, now time.Time) pause {
	return pause{until: now.Add(steps[min(p.same, len(steps)-1)]), same: p.same + 1}
}

// checkable reports whether a check would take the same way as f: out through
// the router's own connection to the provider. Where the operator has routed
// something elsewhere, the direct path is none of our business.
func checkable(cfg *Config, f Flow) bool {
	return cfg.MaxChecks > 0 && cfg.WANAddr != "" && f.RDst == cfg.WANAddr
}

// accuse notes what has just put f's destination on probation, for ClrCheck to
// look into.
func (s *State) accuse(cfg *Config, f directConn, reason string, now time.Time) {
	if !checkable(cfg, f.Flow) {
		delete(s.checks, f.Dst)
		return
	}
	c := f.accused(cfg, reason)
	c.until, c.cleared = now, s.checks[f.Dst].cleared
	s.checks[f.Dst] = c
}

// accused is what there is to say about c when it speaks against its address.
func (c directConn) accused(cfg *Config, reason string) check {
	name := sureName(cfg, c)
	return check{reason: reason, flow: c.Flow, name: name, nameSure: name != ""}
}

// awaited reports whether the first check of dst's accusation is still to come.
func (s *State) awaited(dst string, now time.Time) bool {
	c, ok := s.checks[dst]
	return ok && c.same == 0 && now.Sub(s.doubts[dst].begun) < holdVerdict &&
		(!s.checking[dst].since.IsZero() || !now.Before(c.until))
}

// stuck reports whether c may have been cut off: the client has asked for
// something, and before more came back than a freeze lets pass, all went silent.
// So does any connection that has said what it had to say, which is why nothing
// follows from this but a check.
func (s *State) stuck(cfg *Config, c directConn, now time.Time) bool {
	quiet := now.Sub(c.got)
	return c.TCPState == "ESTABLISHED" && c.RP <= freezeLimit && asked(c.Flow) &&
		quiet >= cfg.StuckAfter && quiet < stuckFor && !c.got.Equal(s.resumed)
}

// urgency orders the stuck ones. No answer at all, or none to what the client
// still sent a second after the last one, is trouble more often than not. The
// rest go by how much they have received: a page that froze had filled all of its
// few packets, a chat that is merely quiet had not.
func (c directConn) urgency() uint64 {
	if received(c.Flow) < minAnswer || c.sent.Sub(c.got) >= time.Second {
		return math.MaxUint64
	}
	return c.RB
}

// question is the check of c's address, under the best name there is.
func (c check) question(cfg *Config) Action {
	a := Action{Kind: ActionCheckDirect, IP: c.flow.Dst, Flow: c.flow, Reason: c.reason, Name: c.name, NameSure: c.nameSure}
	if !a.NameSure && cfg.NameOf != nil {
		if name, from := cfg.NameOf(c.flow); name != "" {
			a.Name, a.NameSure = name, from == NameAsked
		}
	}
	return a
}

// ClrCheck picks the addresses whose direct path the router should try itself
// (ActionCheckDirect), cfg.MaxChecks at a time, the most urgent first:
//
//   - one with a connection that may have been cut off, see stuck. It is not
//     redirected until the check says so, and its user is waiting;
//   - whatever has just been put on probation. Is it blocked, or was that a
//     moment's trouble?
//   - a confirmed one while it is in use: first after cfg.ProvenTTL, then twice
//     in cfg.OKTTL. Blocks get lifted, and some trouble only looked like one.
//
// ClrChecked gets the answers.
func ClrCheck(cfg *Config, state *State, flows []Flow, now time.Time) []Action {
	if cfg.MaxChecks <= 0 || cfg.WANAddr == "" {
		return nil
	}
	state.look(cfg, flows, now)
	for dst, run := range state.checking {
		switch at := state.alive().Sub(run.since); {
		case now.Sub(run.since) > checkLost:
			delete(state.checking, dst)
		case at >= witnessFrom && at <= witnessUntil:
			run.witnessed = true
			state.checking[dst] = run
		}
	}
	var actions []Action
	ask := func(a Action, p pause) {
		if now.Before(p.until) || !state.checking[a.IP].since.IsZero() || len(state.checking) >= cfg.MaxChecks {
			return
		}
		state.checking[a.IP] = checkRun{since: now}
		actions = append(actions, a)
	}
	var stuck []directConn
	for _, f := range state.direct.seen {
		if f.L4Proto != 6 || !checkable(cfg, f.Flow) {
			continue
		}
		if f.far.Equal(now) { // no need to try that ourselves
			at := siteOf(f.accused(cfg, "").question(cfg))
			p := state.idle[at]
			p.until = later(p.until, now.Add(pauseWorks[0]))
			state.idle[at] = p
		}
		if state.stuck(cfg, f, now) && candidateOK(state, f.Dst, now) && !isExcludedDst(cfg, f.Dst) && !excludedSite(cfg, f) {
			stuck = append(stuck, f)
		}
	}
	sort.Slice(stuck, func(i, j int) bool { return stuck[i].urgency() > stuck[j].urgency() })
	for _, f := range stuck {
		a := f.accused(cfg, ReasonFrozen).question(cfg)
		ask(a, state.idle[siteOf(a)])
	}
	for _, byName := range []bool{false, true} { // those that somebody has complained about go first
		for i := range state.Test {
			for dst := range state.Test[i] {
				c, accused := state.checks[dst]
				if d := state.doubts[dst]; accused && state.Test[i].has(dst, now) && d.byName == byName && !d.unused {
					ask(c.question(cfg), c.pause)
				}
			}
		}
	}
	for _, n := range state.tunnel.news {
		if c, ok := state.checks[n.dst]; ok && n.answered {
			if _, tier := state.tierOf(n.dst, now); tier == TierConfirmed {
				ask(c.question(cfg), c.pause)
			}
		}
	}
	return actions
}

// ClrChecked acts on what a check has found.
func ClrChecked(cfg *Config, state *State, r CheckResult, now time.Time) []Action {
	dst, verdict := r.Asked.IP, r.Got.Verdict
	run := state.checking[dst]
	delete(state.checking, dst)
	if isExcludedDst(cfg, dst) {
		return nil // by now
	}
	i, tier := state.tierOf(dst, now)
	if tier == "" {
		// Nothing but a silence speaks against it so far, so for anything that a
		// server may do of its own accord the name has to be the right one.
		cut := verdict == directpath.Frozen || (r.Asked.NameSure && (verdict == directpath.NoAnswer || verdict == directpath.Reset))
		if cut && candidateOK(state, dst, now) && !(r.Asked.NameSure && excludedName(cfg, r.Asked.Name)) {
			return state.cutOff(cfg, r, now)
		}
		state.leaveAlone(r, now)
		return nil
	}

	c := state.checks[dst]
	if flowKey(c.flow) != flowKey(r.Asked.Flow) {
		return nil // accused of something else by now, so ClrCheck will ask again
	}
	c.name, c.nameSure = r.Got.Name, r.Asked.NameSure
	hasty := c.reason == ReasonFirstSYN && tier == TierProbation
	blocked := false
	switch verdict {
	case directpath.Frozen:
		blocked = true
	case directpath.NoAnswer, directpath.Reset:
		// A server that is not told whom the hello is for may well refuse it.
		blocked = c.name != ""
	case directpath.NoConnect:
		// The address's fault only if others were being answered meanwhile, and
		// not just those at home, see witnessed.
		blocked = run.witnessed && state.tunnel.trouble.Before(run.since)
	}
	if hasty && (blocked || verdict == directpath.Works) {
		state.hasty.learn(blocked, now)
	}
	var actions []Action
	switch {
	case !c.nameSure:
	case verdict == directpath.Works:
		actions = state.fine(c.name)
	case blocked && (tier == TierConfirmed || c.reason == ReasonKnownName):
		actions = state.learn(cfg, c.name, now) // the tunnel has already helped
	}

	switch {
	case blocked && tier == TierConfirmed:
		c.pause = pause{until: now.Add(cfg.OKTTL / 2)}
		state.OKSince[i][dst] = now // the limit is for those that nobody looks after, see judgeOK
	case blocked:
		c.pause = pause{until: now.Add(cfg.ProvenTTL)}
		d := state.doubts[dst]
		d.proven = true
		state.doubts[dst] = d
	case verdict == directpath.Works && c.disproved() && (c.tentative() || now.Sub(c.cleared) >= clearedFor):
		if !c.tentative() { // those must not spoil the next one's chance
			c.cleared = now
		}
		state.checks[dst] = c
		state.drop(dst)
		state.leaveAlone(r, now)
		return append(actions, Action{Kind: ActionRemoveIP, IP: dst, Reason: ReasonWorksDirectly, Name: c.name})
	case tier == TierProbation:
		c.pause = c.longer(pauseProbation, now)
	case verdict == directpath.Works:
		c.pause = c.longer(pauseWorks, now)
	default:
		c.pause = c.longer(pauseUnclear, now)
	}
	state.checks[dst] = c

	switch {
	case tier == TierConfirmed:
	case state.doubts[dst].answered() && !state.doubted(dst, now):
		actions = append(actions, state.confirm(cfg, i, dst, now)...) // ClrJudge has only been waiting for this
	case blocked:
		state.Test[i].add(dst, now, cfg.ProvenTTL)
		actions = append(actions, Action{Kind: ActionAddIP, IP: dst, TTL: cfg.ProvenTTL, Tier: TierProbation, Reason: ReasonProven, Name: c.name})
	}
	return actions
}

// tentative reports whether c is accused on so little that being cleared of it
// means nothing for the next time.
func (c check) tentative() bool {
	return c.reason == ReasonFirstSYN || c.reason == ReasonKnownName
}

// disproved reports whether the direct path working for us means that c's
// accusation was wrong. An address that would not even connect is easy to
// clear. But a filter that goes by the name lets every other name through, so
// the rest takes a check under the very name that the connection had asked for.
// And of QUIC a TCP connection knows nothing.
func (c check) disproved() bool {
	switch c.reason {
	case ReasonFirstSYN, ReasonSilentSYN, ReasonFrozen:
		return true
	}
	return c.nameSure && c.flow.L4Proto == 6
}

// leaveAlone puts off the next check of r's site for looking stuck: this one has
// found nothing to worry about.
func (s *State) leaveAlone(r CheckResult, now time.Time) {
	steps := pauseUnclear
	if r.Got.Verdict == directpath.Works {
		steps = pauseWorks
	}
	at := siteOf(r.Asked)
	s.idle[at] = s.idle[at].longer(steps, now)
}

// cutOff puts an address on probation that connections turned out to get stuck
// on. Its own are torn down: those that have already, and the others because
// they will.
func (s *State) cutOff(cfg *Config, r CheckResult, now time.Time) []Action {
	dst := r.Asked.IP
	s.Test[0].add(dst, now, cfg.ProvenTTL)
	d := doubt{begun: now, proven: true}
	if r.Asked.NameSure {
		d.name = r.Got.Name
	}
	s.doubts[dst] = d
	s.checks[dst] = check{
		reason: ReasonFrozen, flow: r.Asked.Flow, name: r.Got.Name, nameSure: r.Asked.NameSure,
		pause: pause{until: now.Add(cfg.ProvenTTL)}, cleared: s.checks[dst].cleared,
	}
	actions := []Action{{Kind: ActionAddIP, IP: dst, TTL: cfg.ProvenTTL, Flow: r.Asked.Flow, Tier: TierProbation, Reason: ReasonFrozen, Name: r.Got.Name}}
	for _, f := range s.direct.seen {
		if f.Dst == dst && f.L4Proto == 6 {
			actions = append(actions, s.tear(f.Flow))
		}
	}
	return actions
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
