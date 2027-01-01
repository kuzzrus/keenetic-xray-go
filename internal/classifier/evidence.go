package classifier

import "time"

// What conntrack can prove about a connection. Its counters cover whole IP
// packets, headers included, so "did the other side send any data" has to be
// worked out from how much the packets weigh.

const (
	// minAnswer is how far above bare packets the replies must weigh to count
	// as data. More than an ACK with every option it can carry adds (28 bytes),
	// less than any TLS or HTTP answer.
	minAnswer = 64
	// minRequest is the same for what the client sent; smaller, because the
	// shortest real requests are.
	minRequest = 32
	// maxBareReplies: past this many replies "nothing but ACKs" describes a
	// long upload, not somebody waiting for an answer.
	maxBareReplies = 10
)

// bareBytes is the most n packets without payload weigh: 20 bytes of IP header,
// 20 of TCP and 12 of timestamps each, plus 8 for the extra options of the one
// SYN among them.
func bareBytes(n uint64) uint64 { return 52*n + 8 }

// asked reports whether the client got as far as sending a request.
func asked(f Flow) bool { return f.OB >= bareBytes(f.OP)+minRequest }

// received is how much data came back, give or take the headers; zero or less
// when it was all handshake and ACKs.
func received(f Flow) int64 { return int64(f.RB) - int64(bareBytes(f.RP)) }

// silent reports whether nothing but a handshake, ACKs or a reset came back.
// Not the opposite of "received data": what falls between the two proves
// neither.
//
// An ACK weighs a little more when an earlier packet is missing, and that is what
// comes back when a filter swallows the first half of a TLS hello and lets the
// second pass. TCP options come in fours, unlike the 7 bytes of a TLS alert.
func silent(f Flow) bool {
	r := received(f)
	return f.RP <= maxBareReplies && (r <= 0 || (r%4 == 0 && r < minAnswer))
}

// waiting reports whether the client has sent a SYN or a request that nothing
// has answered yet.
func waiting(f Flow) bool {
	return silent(f) && (f.TCPState == "SYN_SENT" || (f.TCPState == "ESTABLISHED" && asked(f)))
}

// resetUnanswered reports whether the connection was reset in answer to a
// request. At least two replies: with one -- the SYN-ACK -- the reset came from
// the client, which is how every program that races several connections drops
// the losers, and says nothing about the address.
//
// And replies that add up to a multiple of four, as TCP headers do whatever
// their options, timestamps or none, a reset included. A server that will not
// have the client answers its hello with a TLS alert, seven bytes, and hangs
// up; when a reset follows, that weighs less than bare packets "would" -- the
// reset has no timestamps, and on a connection without them (Windows asks for
// none) no packet has -- and silent takes it for nothing at all. A server that
// works was promoted as one cut off by a filter.
//
// The other way it errs on the side of leaving the address alone: replies
// that are not all TCP headers, an ICMP error counted into the same entry for
// one, may make an odd weight of a reset that a filter did send. Only here:
// everywhere else silent is also what sorts a connection into one pass or
// another, and narrowing it there moves connections between them.
func resetUnanswered(f Flow) bool {
	return f.TCPState == "CLOSE" && f.RP >= 2 && asked(f) && silent(f) && received(f)%4 == 0
}

// viaTunnel reports whether f went through the tunnel: our REDIRECT sends it to
// xray's own port, which conntrack shows as the source port of the replies. It
// is the only thing that tells "works through the tunnel" from "works
// directly" -- the redirect set only says where the next connection will go.
func viaTunnel(cfg *Config, f Flow) bool {
	return cfg.RedirectPort != 0 && f.RSPort == cfg.RedirectPort
}

// maxLookGap caps how much waiting one look can add: the loop shares its
// goroutine with the changes of rules that a fail-open and the way back from
// it take, which can hold it for many seconds, and stands still while the
// redirect is failed open.
const maxLookGap = time.Second

// look compares the web connections from the LAN with what conntrack showed of
// them last time. Every pass calls it with the tick's own now, and the first
// one does the work for the rest.
func (s *State) look(cfg *Config, flows []Flow, now time.Time) {
	if s.looked.Equal(now) {
		return
	}
	gap := now.Sub(s.looked)
	s.tunnel.step = min(gap, maxLookGap)
	s.looked = now

	heard, direct, tunnel := s.alive(), s.direct.flows, s.tunnel.flows
	directAlive, tunnelAlive := s.direct.alive, s.tunnel.alive
	s.direct.flows, s.direct.seen = make(map[string]directFlow, len(direct)), s.direct.seen[:0]
	s.tunnel.flows, s.tunnel.news = make(map[string]tunnelFlow, len(tunnel)), s.tunnel.news[:0]
	for _, f := range flows {
		if (f.L4Proto != 6 && f.L4Proto != 17) || !promotableDst(f.L4Proto == 17, f.DPort) || !fromLAN(cfg, f.Src) {
			continue
		}
		key := flowKey(f)
		if viaTunnel(cfg, f) {
			s.tunnel.see(key, f, tunnel[key], now)
		} else if !isPrivateDst(f.Dst) {
			s.direct.see(cfg, key, f, direct[key], heard, now)
		}
	}
	if gap > cfg.ProofWindow {
		// The first look of all, or the first in a while. It shows replies
		// that came some time ago, nobody knows when: no sign of life.
		s.direct.alive, s.tunnel.alive = directAlive, tunnelAlive
		s.resumed = now
	}
}

// alive is the latest look that showed something new coming back to anyone, past
// the tunnel or through it. Silence says something about one address only while
// others are being answered: with the connection to the provider down, every
// address looks like that.
func (s *State) alive() time.Time {
	if s.tunnel.alive.After(s.direct.alive) {
		return s.tunnel.alive
	}
	return s.direct.alive
}

// --- past the tunnel ---

// directWatch is how the connections that do not go through the tunnel are
// doing. Those to excluded destinations are among them: such an address is never
// classified, but it does show that the connection to the provider works.
type directWatch struct {
	alive time.Time             // the latest look that showed new data for any of them
	flows map[string]directFlow // by flowKey, as of the latest look
	seen  []directConn          // the same, for the passes to go through
}

// directFlow is the history of one of them. Each time is that of the look that
// first showed the thing.
type directFlow struct {
	op, rp uint64
	data   int64     // received
	first  time.Time // the connection
	sent   time.Time // its latest packet from the client
	before time.Time // the packet before that
	got    time.Time // its latest reply
	far    time.Time // the reply that no frozen connection would have got
	asking time.Time // what it is waiting for an answer to; zero when it is not

	// heard is State.alive as of the look before sent, see State.witnessed.
	heard time.Time

	torn bool   // see State.tear
	site string // what its client had been told about the address when it was new, see NameTold
}

type directConn struct {
	Flow
	directFlow
}

// see takes in f, last seen as fl -- the zero value if it is new.
func (d *directWatch) see(cfg *Config, key string, f Flow, fl directFlow, heard, now time.Time) {
	isNew, replied := fl.first.IsZero(), f.RP != fl.rp
	if isNew {
		fl.first = now
		if cfg.NameOf != nil {
			if name, from := cfg.NameOf(f); from >= NameTold {
				fl.site = name
			}
		}
	}
	if isNew || f.OP != fl.op {
		fl.sent, fl.before, fl.heard = now, fl.sent, heard
	}
	if isNew || replied {
		fl.got = now
	}
	if f.RP > freezeLimit && fl.rp <= freezeLimit {
		fl.far = now
	}
	// Of a TCP connection only data is a sign of life. Some that pass for
	// direct ones here go to an interface of the router's own, such as Proxy0,
	// and that accepts them on the spot even with the provider down.
	data := received(f)
	if replied && f.RP > 0 && (f.L4Proto == 17 || (data >= minAnswer && data > fl.data)) {
		d.alive = now
	}
	switch {
	case !waiting(f):
		fl.asking = time.Time{}
	case replied || fl.asking.IsZero():
		fl.asking = now
	}
	fl.op, fl.rp, fl.data = f.OP, f.RP, data
	d.flows[key] = fl
	d.seen = append(d.seen, directConn{f, fl})
}

// tear has f's conntrack entry deleted, so that the next packet from the client
// is routed anew. Once is enough: if that packet comes to pass for a direct
// connection again, there is something wrong that this cannot put right.
func (s *State) tear(f Flow) Action {
	key := flowKey(f)
	if fl, ok := s.direct.flows[key]; ok {
		fl.torn = true
		s.direct.flows[key] = fl
	}
	return Action{Kind: ActionDeleteConntrack, Flow: f}
}

// due is the latest of the client's packets that has had the time to be
// answered. A single look can catch any connection between the question and the
// answer: half a second is the interval between two looks, a round trip is a
// tenth to a third of it.
func (c directConn) due(cfg *Config, now time.Time) time.Time {
	if now.Sub(c.sent) >= cfg.SecondLook {
		return c.sent
	}
	return c.before
}

// unanswered reports whether the connection has been waiting for a first answer
// across two looks.
func (c directConn) unanswered(cfg *Config, now time.Time) bool {
	return !c.asking.IsZero() && now.Sub(c.asking) >= cfg.SecondLook && !c.abandoned(cfg, now)
}

// abandoned reports whether nobody is asking any more. The entry of a connection
// its client gave up on, or whose client left the network, stays in conntrack
// for minutes (SYN_SENT) or days (ESTABLISHED), and would go on testifying
// against the address long after the trouble was over.
func (c directConn) abandoned(cfg *Config, now time.Time) bool {
	return now.Sub(c.sent) > cfg.StaleAfter
}

// --- through the tunnel ---

// tunnelWatch is how the tunnelled connections are doing, and how long each
// destination has kept its own waiting.
type tunnelWatch struct {
	alive   time.Time             // the latest look that showed new data for any of them
	trouble time.Time             // the latest look that showed the tunnel itself out of order, see waited
	flows   map[string]tunnelFlow // by flowKey, as of the latest look
	news    []tunnelNews          // what that look has to say, one entry per destination
	step    time.Duration         // how much time it adds to a wait
	waits   map[string]tunnelWait // by destination, only those on probation or confirmed
}

// tunnelFlow is one tunnelled connection at the last look.
type tunnelFlow struct {
	received int64
	waiting  bool
}

// tunnelNews: data arrived from dst, or a connection to it that was already
// waiting at the previous look still is. An answer wins over a wait: a
// destination that answers one of its connections works, whatever became of the
// others.
type tunnelNews struct {
	dst      string
	answered bool
	flow     Flow // one of the connections
}

// tunnelWait is how long a destination's connections have gone unanswered in
// the tunnel since it last answered one. Time during which nobody at all was
// answered is not in it.
type tunnelWait struct {
	total  time.Duration
	proven time.Duration // the part of it with the tunnel answering others
}

// see takes in f, last seen as prev -- the zero value if it is new.
func (t *tunnelWatch) see(key string, f Flow, prev tunnelFlow, now time.Time) {
	cur := tunnelFlow{received: received(f), waiting: waiting(f)}
	t.flows[key] = cur

	answered := cur.received >= minAnswer && cur.received > prev.received
	if answered {
		t.alive = now
	}
	if !answered && !(cur.waiting && prev.waiting) {
		return
	}
	for i := range t.news {
		if t.news[i].dst == f.Dst {
			t.news[i].answered = t.news[i].answered || answered
			return
		}
	}
	t.news = append(t.news, tunnelNews{dst: f.Dst, answered: answered, flow: f})
}

// waited adds the latest look to dst's wait and returns the new total.
func (s *State) waited(cfg *Config, dst string, now time.Time) tunnelWait {
	w := s.tunnel.waits[dst]
	if now.Sub(s.alive()) <= cfg.ProofWindow {
		w.total += s.tunnel.step
	}
	if now.Sub(s.tunnel.alive) <= cfg.ProofWindow {
		w.proven += s.tunnel.step
	}
	s.tunnel.waits[dst] = w
	if w.total >= cfg.ProofWindow && w.unproven(cfg) {
		s.tunnel.trouble = now
	}
	return w
}

// unproven reports whether not one answer came through the tunnel for anyone
// during the wait. (The window that follows an answer from before the wait can
// account for up to cfg.ProofWindow on its own.)
func (w tunnelWait) unproven(cfg *Config) bool { return w.proven < cfg.ProofWindow }

// --- doubt ---

// doubt is why an answer through the tunnel may be too little to confirm an
// address on probation: the tunnel may not have helped at all, and the answer
// mean only that an outage is over.
//
// A probation loaded from disk has none, and that comes to the same as unsure
// (nothing is Before a zero begun). Just as well: what put the address there is
// not in the file, and restarting things is what people do when the internet is
// gone.
type doubt struct {
	begun  time.Time // the probation
	unsure bool      // nobody else was being answered either when it went silent
	proven bool      // a check has found the direct path useless, see ClrChecked: no doubt left
	again  bool      // the tunnel had answered in the last probation, too
	helped time.Time // when it last answered through the tunnel without getting confirmed
	answer time.Time // when it first did, in the latest probation that it answered in

	name   string // the site, to be remembered if it is confirmed; "" unless there is no doubt about that
	byName bool   // here for that name alone (ClrNamed), nobody has complained about the address
	unused bool   // ... or even connected to it yet
}

// answered reports whether it has done so during this probation.
func (d doubt) answered() bool { return !d.helped.IsZero() && !d.helped.Before(d.begun) }

// secondTry is how long the last answer of a doubted address is remembered for
// the next probation: State.Expire forgets it after that. Browsers keep an idle
// connection for five minutes or so, and the next try directly is only made
// after that.
const secondTry = 15 * time.Minute

// witnessed reports whether, between the client's last two packets, somebody
// else got an answer. If neither of the two did, then not for want of a
// connection to the provider. Only answers that came before the latest packet
// left count: one from the same look, or a later one, may be the end of an
// outage that has swallowed the packet. Nor does one from long before it, which
// may be older than the outage.
//
// An outage need not be complete, though: when only the provider's way abroad
// is down, sites at home go on answering. What gives that one away is the
// tunnel, which leads abroad as well and is in trouble at the same time.
func (s *State) witnessed(cfg *Config, c directConn) bool {
	return !c.before.IsZero() && !c.heard.Before(c.before) &&
		c.sent.Sub(c.heard) <= cfg.ProofWindow && s.tunnel.trouble.Before(c.before)
}

// accepted reports whether the address itself has replied to c a moment ago.
// One that has just accepted the connection and then says nothing is its own
// witness. An outage that began right between the two is a rare thing.
func (s *State) accepted(cfg *Config, c directConn, now time.Time) bool {
	return now.Sub(c.got) <= cfg.ProofWindow && !c.got.Equal(s.resumed)
}

// stillHelps notes that the tunnel has answered for dst, which is in no tier. If
// its last probation ended in doubt, connections from then may live on for long,
// and the direct path gets its other try only when they are gone.
func (s *State) stillHelps(dst string, now time.Time) {
	if d, ok := s.doubts[dst]; ok && !d.helped.IsZero() {
		d.helped = now
		s.doubts[dst] = d
	}
}

// doubted decides whether the answer that dst, on probation, has just given is
// in doubt. During an outage everything looks blocked directly and is silent
// through the tunnel, too; then the connection is back and the answers with it,
// all of them through the tunnel. Confirming those kept healthy sites in it for
// hours: 24 of the 25 opened in a 20-second outage on a bench (2026-12-27).
// Hence the witness -- and the look at the tunnel, for trouble that began only
// after the address had gone on probation.
//
// A doubted address keeps its redirect to the end of the probation and then gets
// another try directly. If that fails as well, and the tunnel helps again, it is
// no coincidence any more: the second answer in a row counts.
func (s *State) doubted(dst string, now time.Time) bool {
	d := s.doubts[dst]
	if d.proven || d.again || (!d.unsure && s.tunnel.trouble.Before(d.begun)) {
		return false
	}
	s.helped(dst, now)
	return true
}

// helped notes that dst, on probation, has answered through the tunnel, though
// that is not enough yet.
func (s *State) helped(dst string, now time.Time) {
	d := s.doubts[dst]
	if !d.answered() {
		d.answer = now
	}
	d.helped = now
	s.doubts[dst] = d
	delete(s.tunnel.waits, dst)
}
