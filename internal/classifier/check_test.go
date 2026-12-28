package classifier

import (
	"fmt"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/directpath"
)

const wanAddr = "203.0.113.20"

// leaving is f with the router's own address on the way out: what a check goes
// the same way as.
func leaving(f Flow) Flow {
	f.RDst = wanAddr
	return f
}

// checkSim is a judgeSim on a router that checks the direct path itself.
type checkSim struct {
	*judgeSim
	asked []Action        // for a check, at the latest tick
	names map[uint]string // by the client's port, the sites that the L7 capture has seen
}

func newCheckSim(t *testing.T) *checkSim {
	s := &checkSim{judgeSim: newJudgeSim(t), names: map[uint]string{}}
	s.cfg.MaxChecks, s.cfg.WANAddr = 2, wanAddr
	s.cfg.NameOf = func(f Flow) (string, NameSource) {
		if s.names[f.SPort] == "" {
			return "", NameUnknown
		}
		return s.names[f.SPort], NameAsked
	}
	return s
}

func (s *checkSim) tick(flows ...Flow) []Action {
	got := s.judgeSim.tick(flows...)
	s.asked = ClrCheck(s.cfg, s.state, flows, s.now)
	for _, a := range s.asked {
		if a.Kind != ActionCheckDirect {
			s.t.Fatalf("ClrCheck decided something: %+v", a)
		}
	}
	return got
}

// idle ticks for d with nothing but flows as they are.
func (s *checkSim) idle(d time.Duration, flows ...Flow) (done, asked []Action) {
	for end := s.now.Add(d); s.now.Before(end); {
		done = append(done, s.tick(flows...)...)
		asked = append(asked, s.asked...)
	}
	return done, asked
}

// accuse is judgeSim's, for a connection that leaves through the provider. It
// returns the check that came of it, if one did.
func (s *checkSim) accuse(reason string) (asked Action) {
	s.t.Helper()
	flow := accused[reason]
	switch reason {
	case ReasonClosedNoReply:
		flow = func(int) Flow { return tcpFlow("CLOSE", 4, 1000, 2, 112) }
	case ReasonFirstSYN:
		flow = accused[ReasonSilentSYN]
	case ReasonSilentSYN: // the first one is enough otherwise
		s.state.hasty.until = s.now.Add(time.Minute)
	}
	for i := 0; i < 20; i++ {
		got := s.tick(leaving(flow(i)), elsewhere(i))
		if len(s.asked) > 1 || (len(s.asked) == 1 && asked.IP != "") {
			s.t.Fatalf("setup: asked %+v after %+v", s.asked, asked)
		}
		if len(s.asked) == 1 {
			asked = s.asked[0]
		}
		if len(got) > 0 {
			if got[0].Reason != reason || got[0].Tier != TierProbation {
				s.t.Fatalf("setup: actions = %+v, want a probation for %s", got, reason)
			}
			return asked
		}
	}
	s.t.Fatalf("setup: never put on probation for %s", reason)
	return asked
}

// answer is what comes of a if the check was made under this name.
func (s *checkSim) answer(a Action, v directpath.Verdict, name string, sure bool) []Action {
	a.Name, a.NameSure = name, sure
	return ClrChecked(s.cfg, s.state, CheckResult{
		Asked: a, Got: directpath.Result{Verdict: v, Name: name},
	}, s.now)
}

// othersAnswered lets the four seconds pass that a check takes to give up on
// connecting. From from until to, others are being answered.
func (s *checkSim) othersAnswered(from, to time.Duration) {
	began := s.now
	for i := 100; s.now.Sub(began) < 4*time.Second; i++ {
		if at := s.now.Sub(began); at >= from && at < to {
			s.tick(elsewhere(i))
		} else {
			s.tick()
		}
	}
}

func (s *checkSim) wantOne(got []Action, kind ActionKind, tier Tier, reason string, ttl time.Duration) {
	s.t.Helper()
	if len(got) != 1 || got[0].Kind != kind || got[0].Tier != tier || got[0].Reason != reason || got[0].TTL != ttl || got[0].IP != blockedDst {
		s.t.Fatalf("actions = %+v, want one: kind %d, tier %q, reason %q, for %v", got, kind, tier, reason, ttl)
	}
}

// frozenDownload has got n packets of an answer and hears no more.
func frozenDownload(n uint64) Flow {
	return leaving(tcpFlow("ESTABLISHED", 5+n/2, 60+52+569+52*(n/2), n, 60+1492*(n-1)))
}

// --- what gets checked ---

func TestClrCheck_AskedAsSoonAsAccused(t *testing.T) {
	for _, reason := range []string{ReasonFirstSYN, ReasonSilentSYN, ReasonTCPStall, ReasonLateStall, ReasonClosedNoReply} {
		s := newCheckSim(t)
		a := s.accuse(reason)
		// Late stalls are slow to accuse: by then the connection has been silent
		// for long enough to look frozen, too.
		if a.IP != blockedDst || (a.Reason != reason && reason != ReasonLateStall) || a.Flow.Src != lanSrc || a.Flow.DPort != 443 || a.Name != "" {
			t.Errorf("%s: asked %+v, want a check of %s for the connection to blame", reason, a, blockedDst)
		}
		if _, asked := s.idle(checkLost / 2); len(asked) != 0 {
			t.Errorf("%s: asked again while the check is under way: %+v", reason, asked)
		}
	}
}

// Somebody has routed this destination elsewhere, the way out is not known, or
// the operator wants no checks: all goes on as it would without them.
func TestClrCheck_NotOurBusiness(t *testing.T) {
	for name, change := range map[string]func(cfg *Config){
		"another way out":  func(cfg *Config) { cfg.WANAddr = "203.0.113.99" },
		"no way out":       func(cfg *Config) { cfg.WANAddr = "" },
		"switched off":     func(cfg *Config) { cfg.MaxChecks = 0 },
		"excluded by hand": func(cfg *Config) { cfg.UserExcluded = func(ip string) bool { return ip == otherStuck } },
		"excluded as local": func(cfg *Config) {
			cfg.ExcludedRangeLookup = func(ip string) (string, bool) { return "", ip == otherStuck }
		},
	} {
		s := newCheckSim(t)
		change(s.cfg)
		s.tick(toward(frozenDownload(10), otherStuck, 51000))
		if _, asked := s.idle(10*time.Second, toward(frozenDownload(19), otherStuck, 51000)); len(asked) != 0 {
			t.Errorf("%s: asked %+v about an idle connection", name, asked)
		}
		if s.cfg.MaxChecks == 0 || s.cfg.WANAddr != wanAddr {
			if a := s.accuse(ReasonTCPStall); a.IP != "" {
				t.Errorf("%s: asked %+v", name, a)
			}
			if got := s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30)); len(got) != 1 || got[0].Tier != TierConfirmed {
				t.Errorf("%s: actions = %+v, want the address confirmed without waiting for anything", name, got)
			}
		}
	}
}

const otherStuck = "9.9.9.9"

func TestClrCheck_StuckConnections(t *testing.T) {
	closing := frozenDownload(19)
	closing.TCPState = "FIN_WAIT"
	for name, c := range map[string]struct {
		f    Flow
		want bool
	}{
		"a download cut off":              {frozenDownload(19), true},
		"the last packet that may pass":   {frozenDownload(freezeLimit), true},
		"an upload cut off":               {leaving(tcpFlow("ESTABLISHED", 27, 30000, 14, 4000)), true},
		"cut off in the TLS handshake":    {leaving(tcpFlow("ESTABLISHED", 7, 60+6*52+1589, 6, 60+5*52+4097)), true},
		"a hello acknowledged, no answer": {leaving(tcpFlow("ESTABLISHED", 4, 60+3*52+1589, 2, 60+52)), true},
		"one packet too many":             {frozenDownload(freezeLimit + 1), false},
		"connected, but nothing asked":    {leaving(tcpFlow("ESTABLISHED", 2, 60+52, 1, 60)), false},
		"being closed":                    {closing, false},
		"through the tunnel":              {tunnelled(frozenDownload(19)), false},
		"out through another provider":    {tcpFlow("ESTABLISHED", 7, 2000, 6, 5000), false},
		"QUIC, not what a check tries":    {leaving(udpFlow(443, 10, 9000, 9, 9000)), false},
	} {
		s := newCheckSim(t)
		before := c.f
		before.OP, before.OB, before.RP, before.RB = 1, 60, 0, 0
		s.tick(before)
		s.tick(c.f)
		if _, asked := s.idle(s.cfg.StuckAfter-classifyIntervalForTest, c.f); len(asked) != 0 {
			t.Errorf("%s: asked %+v before %v of silence", name, asked, s.cfg.StuckAfter)
		}
		_, asked := s.idle(2*time.Second, c.f)
		if got := len(asked) == 1 && asked[0].IP == blockedDst && asked[0].Reason == ReasonFrozen; got != c.want || len(asked) > 1 {
			t.Errorf("%s: asked %+v, want a check: %v", name, asked, c.want)
		}
	}
}

// One that is merely pausing between two packets is not stuck, one that has been
// idle for long is not either, and what a start finds has been idle for nobody
// knows how long.
func TestClrCheck_StuckIsAMomentNotAState(t *testing.T) {
	s := newCheckSim(t)
	for n := uint64(14); n <= freezeLimit; n++ {
		if _, asked := s.idle(s.cfg.StuckAfter-classifyIntervalForTest, frozenDownload(n)); len(asked) != 0 {
			t.Fatalf("asked %+v about a slow download", asked)
		}
	}

	s = newCheckSim(t)
	s.cfg.MaxChecks = 1
	s.tick(toward(frozenDownload(10), otherStuck, 51000), frozenDownload(10))
	if _, asked := s.idle(stuckFor+time.Second, toward(frozenDownload(19), otherStuck, 51000), frozenDownload(19)); len(asked) != 1 {
		t.Fatalf("asked %+v, want one at a time", asked)
	}
	if _, asked := s.idle(checkLost, toward(frozenDownload(19), otherStuck, 51000), frozenDownload(19)); len(asked) != 0 {
		t.Errorf("asked %+v long after the connection fell silent", asked)
	}

	s = newCheckSim(t)
	s.state = NewState()
	if _, asked := s.idle(10*time.Second, frozenDownload(19)); len(asked) != 0 {
		t.Errorf("asked %+v about connections from before the start", asked)
	}
}

// A client's connection that got further than any frozen one would settles it
// for the site, and costs nothing.
func TestClrCheck_NotWhereTheClientsGetThrough(t *testing.T) {
	s := newCheckSim(t)
	s.names[42000], s.names[42001], s.names[42002] = "a.example", "a.example", "b.example"
	s.tick(toward(frozenDownload(freezeLimit), blockedDst, 42000))
	big := toward(frozenDownload(freezeLimit+40), blockedDst, 42000)
	_, asked := s.idle(3*time.Second, big, toward(frozenDownload(19), blockedDst, 42001))
	if len(asked) != 0 {
		t.Errorf("asked %+v about a site that a client is downloading from", asked)
	}
	if _, asked = s.idle(3*time.Second, big, toward(frozenDownload(19), blockedDst, 42002)); len(asked) != 1 || asked[0].Name != "b.example" {
		t.Errorf("asked %+v, want a check of the other site at that address", asked)
	}
	s.answer(asked[0], directpath.Works, "b.example", true)
	s.now = s.now.Add(pauseWorks[0])
	s.tick(big)
	if _, asked = s.idle(3*time.Second, big, toward(frozenDownload(19), blockedDst, 42001)); len(asked) != 1 || asked[0].Name != "a.example" {
		t.Errorf("asked %+v, want a check: the download was an hour ago", asked)
	}
}

// A filter that goes by the name treats the next site at the same address
// differently.
func TestClrCheck_EachSiteForItself(t *testing.T) {
	s := newCheckSim(t)
	stuck := func(sport uint, name string) (asked []Action) {
		s.names[sport] = name
		s.tick(toward(frozenDownload(10), blockedDst, sport), elsewhere(int(sport)))
		_, asked = s.idle(3*time.Second, toward(frozenDownload(19), blockedDst, sport))
		return asked
	}
	for sport, name := range []string{"a.example", "b.example", ""} {
		asked := stuck(uint(42000+sport), name)
		if len(asked) != 1 || asked[0].Name != name || asked[0].NameSure != (name != "") {
			t.Fatalf("asked %+v, want a check under the name %q", asked, name)
		}
		s.wantNothing(s.answer(asked[0], directpath.Works, asked[0].Name, asked[0].NameSure), "it works")
	}
	for sport, name := range []string{"a.example", "b.example", ""} {
		if asked := stuck(uint(43000+sport), name); len(asked) != 0 {
			t.Errorf("asked %+v, though %q has just been found to work", asked, name)
		}
	}
	plain := func(n uint64) Flow {
		f := toward(frozenDownload(n), blockedDst, 43000)
		f.DPort = 80
		return f
	}
	s.tick(plain(10))
	if _, asked := s.idle(3*time.Second, plain(19)); len(asked) != 1 || asked[0].Flow.DPort != 80 {
		t.Errorf("asked %+v, want a check of the other port", asked)
	} else {
		s.answer(asked[0], directpath.Works, "a.example", true)
	}
	asked := stuck(44000, "c.example")
	if len(asked) != 1 {
		t.Fatalf("asked %+v, want a check of the site that is new here", asked)
	}
	s.answer(asked[0], directpath.Frozen, "c.example", true)
	s.wantTier(blockedDst, TierProbation)
}

func TestClrCheck_SomeAtATime(t *testing.T) {
	s := newCheckSim(t)
	flows := func(n uint64) (out []Flow) {
		for i, dst := range []string{"9.9.9.1", "9.9.9.2", "9.9.9.3", "9.9.9.4"} {
			out = append(out, toward(frozenDownload(n), dst, uint(51000+i)))
		}
		return out
	}
	s.tick(flows(10)...)
	_, asked := s.idle(5*time.Second, flows(19)...)
	if len(asked) != s.cfg.MaxChecks || asked[0].IP == asked[1].IP {
		t.Fatalf("asked %+v, want %d addresses", asked, s.cfg.MaxChecks)
	}
	s.answer(asked[0], directpath.Works, "", false)
	if _, more := s.idle(time.Second, flows(19)...); len(more) != 1 || more[0].IP == asked[0].IP || more[0].IP == asked[1].IP {
		t.Fatalf("asked %+v, want the next one in the place of the one that is done", more)
	}
	// Nobody will ever answer for the rest, and that must not be the end of it.
	s.idle(checkLost + time.Second)
	if a := s.accuse(ReasonTCPStall); a.IP != blockedDst {
		t.Errorf("asked %+v, want the lost checks to have made room", a)
	}
}

// Someone is waiting for a frozen connection to go on, while an address on
// probation goes through the tunnel in the meantime.
func TestClrCheck_TheMostUrgentFirst(t *testing.T) {
	for name, trouble := range map[string]func(retries uint64) Flow{
		"never answered": func(uint64) Flow {
			return tcpFlow("ESTABLISHED", 4, 60+3*52+1589, 2, 60+52)
		},
		"not answered any more": func(retries uint64) Flow {
			return tcpFlow("ESTABLISHED", 7+retries, 60+(6+retries)*52+1589, 6, 60+5*52+4097)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newCheckSim(t)
			flows := func(got bool, retries uint64) (out []Flow) { // connections that fall silent at the same moment
				for i, n := range []uint64{15, 26, 18} {
					if !got {
						n = 10
					}
					out = append(out, toward(frozenDownload(n), []string{"9.9.9.1", "9.9.9.2", "9.9.9.3"}[i], uint(51000+i)))
				}
				if got {
					chat := tcpFlow("ESTABLISHED", 27, 27*120, 27, 27*150)
					out = append(out, toward(leaving(chat), "9.9.9.5", 51004), toward(leaving(trouble(retries)), "9.9.9.4", 51003))
				}
				return append(out, elsewhere(1))
			}
			s.cfg.MaxChecks = 0
			s.tick(flows(false, 0)...)
			s.idle(3*time.Second, flows(true, 0)...)
			s.probation(blockedDst)
			s.cfg.MaxChecks = 1
			s.state.accuse(s.cfg, directConn{Flow: leaving(tcpFlow("CLOSE", 4, 1000, 2, 112))}, ReasonClosedNoReply, s.now)
			for i, want := range []string{"9.9.9.4", "9.9.9.2", "9.9.9.3", "9.9.9.1", "9.9.9.5", blockedDst} {
				s.tick(flows(true, 1)...)
				if len(s.asked) != 1 || s.asked[0].IP != want {
					t.Fatalf("time %d: asked %+v, want %s", i+1, s.asked, want)
				}
				s.answer(s.asked[0], directpath.Works, "", false)
			}
		})
	}
}

// --- what follows ---

func TestClrChecked_Frozen(t *testing.T) {
	s := newCheckSim(t)
	s.names[40000], s.names[40001] = "site.example", "exempt.example"
	other := toward(frozenDownload(freezeLimit+40), blockedDst, 40001)
	quic := leaving(udpFlow(443, 10, 9000, 9, 9000))
	s.tick(frozenDownload(10), other, quic)
	done, asked := s.idle(3*time.Second, frozenDownload(19), other, quic, elsewhere(1))
	if len(done) != 0 || len(asked) != 1 {
		t.Fatalf("setup: actions = %+v, asked = %+v", done, asked)
	}
	got := s.answer(asked[0], directpath.Frozen, "site.example", true)
	s.wantTier(blockedDst, TierProbation)
	s.wantOne(got[:1], ActionAddIP, TierProbation, ReasonFrozen, s.cfg.ProvenTTL)
	if got[0].Name != "site.example" || got[0].Flow.SPort != 40000 {
		t.Errorf("action = %+v, want it to name the site and the connection", got[0])
	}
	if len(got) != 3 || got[1].Kind != ActionDeleteConntrack || got[2].Kind != ActionDeleteConntrack ||
		got[1].Flow.SPort+got[2].Flow.SPort != 40000+40001 {
		t.Errorf("actions = %+v, want both TCP connections to the address torn down and nothing else", got[1:])
	}

	// Its user comes back to it after a while, all alone: no doubt is left that
	// the direct path is the problem.
	s.now = s.now.Add(s.cfg.ProvenTTL - time.Minute)
	s.wantOne(s.tick(toward(answeredFlow(3), blockedDst, 41000)), ActionAddIP, TierConfirmed, ReasonJudgedGood, s.cfg.OKTTL)
}

// A filter may cut a connection off in the TLS handshake. Ours fares the same,
// as long as it is made under the same name.
func TestClrChecked_CutOffInTheHandshake(t *testing.T) {
	for _, verdict := range []directpath.Verdict{directpath.NoAnswer, directpath.Reset} {
		s := newCheckSim(t)
		s.names[40000] = "site.example"
		hello := leaving(tcpFlow("ESTABLISHED", 4, 60+3*52+1589, 2, 60+52))
		done, asked := s.idle(3*time.Second, hello, elsewhere(1))
		if len(done) != 0 || len(asked) != 1 || !asked[0].NameSure {
			t.Fatalf("%s: setup: actions = %+v, asked = %+v", verdict, done, asked)
		}
		got := s.answer(asked[0], verdict, "site.example", true)
		s.wantTier(blockedDst, TierProbation)
		s.wantOne(got[:1], ActionAddIP, TierProbation, ReasonFrozen, s.cfg.ProvenTTL)
	}
}

// Whatever else a check of a connection that merely looks stuck may find, it is
// no reason to redirect anything. And each time the next one can wait longer.
func TestClrChecked_NotFrozen(t *testing.T) {
	for verdict, pauses := range map[directpath.Verdict][]time.Duration{
		directpath.Works:     pauseWorks,
		directpath.Unknown:   pauseUnclear,
		directpath.NoAnswer:  pauseUnclear,
		directpath.Reset:     pauseUnclear,
		directpath.NoConnect: pauseUnclear,
	} {
		s := newCheckSim(t)
		// A server may refuse any name but its own.
		from := NameAsked
		if verdict == directpath.NoAnswer || verdict == directpath.Reset {
			from = NameGuess
		}
		s.cfg.NameOf = func(Flow) (string, NameSource) { return "site.example", from }
		for i, pause := range append(pauses, pauses[2]) {
			sport := uint(42000 + i)
			s.tick(toward(frozenDownload(10), blockedDst, sport), elsewhere(i))
			_, asked := s.idle(3*time.Second, toward(frozenDownload(19), blockedDst, sport))
			if len(asked) != 1 {
				t.Fatalf("%s, time %d: asked %+v, want one check", verdict, i+1, asked)
			}
			s.wantNothing(s.answer(asked[0], verdict, "site.example", from == NameAsked), "the connection may just have been idle")
			s.now = s.now.Add(pause - 10*time.Second)
			s.tick(toward(frozenDownload(10), blockedDst, sport+100))
			if _, asked := s.idle(3*time.Second, toward(frozenDownload(19), blockedDst, sport+100)); len(asked) != 0 {
				t.Fatalf("%s, time %d: asked again within %v", verdict, i+1, pause)
			}
			s.now = s.now.Add(10 * time.Second)
		}
	}
}

func TestClrChecked_Proven(t *testing.T) {
	for _, verdict := range []directpath.Verdict{directpath.Frozen, directpath.NoAnswer, directpath.Reset, directpath.NoConnect} {
		s := newCheckSim(t)
		a := s.accuse(ReasonTCPStall)
		s.othersAnswered(0, 4*time.Second)
		s.wantOne(s.answer(a, verdict, "site.example", true), ActionAddIP, TierProbation, ReasonProven, s.cfg.ProvenTTL)
		s.now = s.now.Add(s.cfg.ProvenTTL - time.Minute)
		s.wantOne(s.tick(toward(answeredFlow(3), blockedDst, 41000)), ActionAddIP, TierConfirmed, ReasonJudgedGood, s.cfg.OKTTL)
	}
}

// An address in doubt (State.doubted) is confirmed the moment the check
// dispels it.
func TestClrChecked_ProvenAfterTheTunnelHasHelped(t *testing.T) {
	for _, reason := range []string{ReasonSilentSYN, ReasonTCPStall} {
		s := newCheckSim(t)
		a := s.accuse(reason)
		s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000)), "the check has the last word")
		s.wantOne(s.answer(a, directpath.NoAnswer, "other.example", false), ActionAddIP, TierConfirmed, ReasonJudgedGood, s.cfg.OKTTL)
		s.wantTier(blockedDst, TierConfirmed)
	}
}

// Some servers do not talk to anybody who does not say whom the hello is for.
func TestClrChecked_NoAnswerToNobodyInParticular(t *testing.T) {
	for _, verdict := range []directpath.Verdict{directpath.NoAnswer, directpath.Reset} {
		s := newCheckSim(t)
		s.wantNothing(s.answer(s.accuse(ReasonTCPStall), verdict, "", false), "that is no proof")
		if s.state.doubts[blockedDst].proven {
			t.Errorf("%s: taken for proof", verdict)
		}
		// By the next time the name is known.
		s.names[40000] = "site.example"
		_, asked := s.idle(pauseProbation[0]+time.Second, elsewhere(40))
		if len(asked) != 1 || asked[0].Name != "site.example" || !asked[0].NameSure {
			t.Fatalf("%s: asked %+v, want another check, under the name", verdict, asked)
		}
		s.wantOne(s.answer(asked[0], verdict, asked[0].Name, true), ActionAddIP, TierProbation, ReasonProven, s.cfg.ProvenTTL)
	}
}

// With the internet gone, nobody answers anything. And when it comes back just
// as the check gives up, the last attempt to connect was made too early for it.
func TestClrChecked_NoConnectNeedsAWitness(t *testing.T) {
	for _, c := range []struct {
		name     string
		from, to time.Duration // when the others are being answered
		want     bool
	}{
		{"nobody", 0, 0, false},
		{"all along", 0, 4 * time.Second, true},
		{"up to the start", 0, 500 * time.Millisecond, false},
		{"in time for the last attempt", 2 * time.Second, 4 * time.Second, true},
		{"too late for the last attempt", 3 * time.Second, 4 * time.Second, false},
	} {
		s := newCheckSim(t)
		a := s.accuse(ReasonSilentSYN)
		s.othersAnswered(c.from, c.to)
		s.answer(a, directpath.NoConnect, "", false)
		s.wantTier(blockedDst, TierProbation)
		if got := s.state.doubts[blockedDst].proven; got != c.want {
			t.Errorf("%s: proven = %v, want %v", c.name, got, c.want)
		}
	}
}

// Nobody else is online, so the first probation leaves a doubt, and a check
// without a name cannot dispel it. The second answer in a row does.
func TestClrChecked_SecondAnswerInARowCounts(t *testing.T) {
	s := newCheckSim(t)
	for round := 1; round <= 2; round++ {
		s.state.hasty.until = s.now.Add(time.Minute) // or the first SYN would do
		var a Action
		for i := 0; i < 20 && a.IP == ""; i++ {
			s.tick(leaving(accused[ReasonSilentSYN](i)))
			if len(s.asked) == 1 {
				a = s.asked[0]
			}
		}
		if a.IP != blockedDst || !s.state.doubts[blockedDst].unsure {
			t.Fatalf("setup, round %d: asked %+v, doubt %+v", round, a, s.state.doubts[blockedDst])
		}
		s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, uint(41000+round))), "the check has the last word")
		s.answer(a, directpath.NoAnswer, "", false)
		s.tick(toward(answeredFlow(6), blockedDst, uint(41000+round)))
		if round == 1 {
			s.wantTier(blockedDst, TierProbation)
			s.idle(s.cfg.TestTTL + pauseProbation[0]) // so that the next one gets checked, too
			s.wantTier(blockedDst, "")
		}
	}
	s.wantTier(blockedDst, TierConfirmed)
}

// --- a single SYN ---

// firstSYN is a connection that has sent its first SYN and nothing else.
func firstSYN(dst string, sport uint) Flow {
	return leaving(toward(tcpFlow("SYN_SENT", 1, 60, 0, 0), dst, sport))
}

// The client repeats its SYN after a second. By then the address has to be in the
// redirect set, or that one is lost as well.
func TestClrFast_TheFirstSYN(t *testing.T) {
	syn := firstSYN(blockedDst, 40000)
	other := syn
	other.RDst = "10.8.0.2"
	for _, c := range []struct {
		name   string
		first  Flow // at the first look
		second Flow // and half a second later
		set    func(s *checkSim)
		want   bool
	}{
		{"unanswered", syn, syn, nil, true},
		{"answered by then", syn, leaving(tcpFlow("ESTABLISHED", 2, 112, 1, 60)), nil, false},
		{"no checks", syn, syn, func(s *checkSim) { s.cfg.MaxChecks = 0 }, false},
		{"no way out known", syn, syn, func(s *checkSim) { s.cfg.WANAddr = "" }, false},
		{"routed elsewhere", other, other, nil, false},
		{"tried already and out again", syn, syn, func(s *checkSim) { s.state.Cooldown[0].add(blockedDst, s.now, time.Minute) }, false},
	} {
		s := newCheckSim(t)
		if c.set != nil {
			c.set(s)
		}
		s.wantNothing(s.tick(c.first), "a single look")
		got := s.tick(c.second)
		if !c.want {
			s.wantNothing(got, c.name)
			continue
		}
		if len(got) != 2 || got[0].Kind != ActionAddIP || got[0].IP != blockedDst || got[0].TTL != s.cfg.TestTTL ||
			got[0].Tier != TierProbation || got[0].Reason != ReasonFirstSYN || got[1].Kind != ActionDeleteConntrack || got[1].Flow != c.second {
			t.Errorf("%s: actions = %+v, want a probation and the connection torn down", c.name, got)
		}
		if len(s.asked) != 1 || s.asked[0].IP != blockedDst {
			t.Errorf("%s: asked %+v, want the direct path checked at once", c.name, s.asked)
		}
	}
}

// After a start, or when the loop has been held up, a connection may be new or
// one that its client gave up on a minute ago.
func TestClrFast_TheFirstSYNOfUnknownAge(t *testing.T) {
	s := &checkSim{judgeSim: &judgeSim{t: t, cfg: testConfig(), state: NewState(), now: time.Now()}, names: map[uint]string{}}
	s.cfg.MaxChecks, s.cfg.WANAddr = 2, wanAddr
	for i := 0; i < 5; i++ {
		s.wantNothing(s.tick(firstSYN(blockedDst, 40000)), "there from the start")
	}
	fresh := firstSYN("198.51.100.7", 40001)
	s.tick(fresh)
	if got := s.tick(fresh); len(got) != 2 {
		t.Errorf("actions = %+v, want a probation for the one that came later", got)
	}
}

// A lost SYN looks the same, so an answer through the tunnel never confirms the
// address on its own: the check has to say that the direct path is no good.
func TestClrChecked_TheFirstSYN(t *testing.T) {
	s := newCheckSim(t)
	for i := 0; i < 3; i++ { // and it is cleared as often as it takes
		a := s.accuse(ReasonFirstSYN)
		s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000)), "the check has the last word")
		s.wantOne(s.answer(a, directpath.Works, "", false), ActionRemoveIP, "", ReasonWorksDirectly, 0)
		s.wantTier(blockedDst, "")
		s.now = s.now.Add(2 * time.Hour)
		s.tick()
	}

	a := s.accuse(ReasonFirstSYN)
	s.idle(holdVerdict+time.Second, toward(answeredFlow(3), blockedDst, 41000))
	s.wantNothing(s.tick(toward(answeredFlow(5), blockedDst, 41000)), "not without the check, however long it takes")
	s.state.checking[blockedDst] = checkRun{since: s.now}
	s.othersAnswered(0, 4*time.Second)
	s.wantOne(s.answer(a, directpath.NoConnect, "", false), ActionAddIP, TierConfirmed, ReasonJudgedGood, s.cfg.OKTTL)
}

// Nor do two of them, when the check could not tell either time.
func TestClrChecked_TheFirstSYNTwice(t *testing.T) {
	s := newCheckSim(t)
	for i := 0; i < 2; i++ {
		s.answer(s.accuse(ReasonFirstSYN), directpath.Unknown, "", false)
		s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000)), "the check could not tell")
		s.wantTier(blockedDst, TierProbation)
		s.idle(s.cfg.TestTTL)
		s.wantTier(blockedDst, "")
		clear(s.state.checking) // the second check of that probation, which nobody has answered
	}
}

// A site that a SYN to got lost can still be cleared of the next accusation.
func TestClrChecked_TheFirstSYNLeavesTheClearance(t *testing.T) {
	s := newCheckSim(t)
	s.wantOne(s.answer(s.accuse(ReasonFirstSYN), directpath.Works, "", false), ActionRemoveIP, "", ReasonWorksDirectly, 0)
	s.idle(5 * time.Second)
	s.wantOne(s.answer(s.accuse(ReasonTCPStall), directpath.Works, "site.example", true), ActionRemoveIP, "", ReasonWorksDirectly, 0)
}

// On a line where a single SYN often means nothing, it takes two again.
func TestClrFast_TheFirstSYNWrongTooOften(t *testing.T) {
	s := newCheckSim(t)
	wrong := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			s.wantOne(s.answer(s.accuse(ReasonFirstSYN), directpath.Works, "", false), ActionRemoveIP, "", ReasonWorksDirectly, 0)
			s.idle(5 * time.Second)
		}
	}
	enough := func() bool {
		syn := firstSYN("198.51.100.7", 40001)
		s.tick(syn)
		got := s.tick(syn)
		s.state.drop(syn.Dst)
		delete(s.state.checking, syn.Dst)
		return len(got) == 2
	}
	wrong(maxWrong - 1)
	if !enough() {
		t.Fatal("not often enough to give up on it")
	}
	wrong(1)
	if enough() {
		t.Fatalf("still enough after %d mistakes in a row", maxWrong)
	}
	s.now = s.now.Add(pauseHasty[0])
	s.tick()
	wrong(maxWrong)
	s.now = s.now.Add(pauseHasty[0])
	s.tick()
	if enough() {
		t.Error("the second pause should be longer than the first")
	}
	s.now = s.now.Add(pauseHasty[1])
	s.tick()

	// One that was right makes up for the ones before.
	wrong(maxWrong - 1)
	a := s.accuse(ReasonFirstSYN)
	s.othersAnswered(0, 4*time.Second)
	s.answer(a, directpath.NoConnect, "", false)
	s.state.drop(blockedDst)
	wrong(maxWrong - 1)
	if !enough() {
		t.Error("the mistakes should have been counted from the one that was right")
	}

	// And so does time.
	s.now = s.now.Add(time.Hour)
	s.tick()
	wrong(maxWrong - 1)
	if !enough() {
		t.Error("mistakes of an hour ago should be forgotten")
	}
}

// Something on the network calls on one address after the other.
func TestClrFast_FirstSYNsByTheHundred(t *testing.T) {
	s := newCheckSim(t)
	scan := func(op uint64) (flows []Flow) {
		for i := uint(0); i < 100; i++ {
			f := firstSYN(fmt.Sprintf("198.51.100.%d", i), 40000+i)
			f.OP, f.OB = op, 60*op
			flows = append(flows, f)
		}
		return flows
	}
	s.tick(scan(1)...)
	if got := s.tick(scan(1)...); len(got) != 2*maxHasty {
		t.Errorf("%d put on probation at once, want %d", len(got)/2, maxHasty)
	}
	s.wantNothing(s.tick(scan(1)...), "no room yet")
	s.tick(scan(1)...)
	if got := s.tick(scan(1)...); len(got) > 2 {
		t.Errorf("%d more after a second and a half, want one at the most", len(got)/2)
	}
	s.tick(scan(2)...)
	if got := s.tick(scan(2)...); len(got) < 2*60 {
		t.Errorf("only %d more after the second SYN: that one does not have to wait", len(got)/2)
	}
}

func TestClrChecked_WorksDirectly(t *testing.T) {
	for _, c := range []struct {
		reason, name string
		sure, want   bool
	}{
		{ReasonFirstSYN, "", false, true}, // it was the address that would not answer
		{ReasonSilentSYN, "", false, true},
		{ReasonTCPStall, "site.example", true, true},
		{ReasonClosedNoReply, "site.example", true, true},
		{ReasonLateStall, "site.example", true, true},
		// The filter may go by the name, and the one that got blocked is not
		// known.
		{ReasonTCPStall, "", false, false},
		{ReasonTCPStall, "other.example", false, false},
		{ReasonClosedNoReply, "other.example", false, false},
	} {
		for _, confirmed := range []bool{false, true} {
			s := newCheckSim(t)
			a := s.accuse(c.reason)
			if confirmed {
				s.state.confirm(s.cfg, 0, blockedDst, s.now)
			}
			got := s.answer(a, directpath.Works, c.name, c.sure)
			if !c.want {
				s.wantNothing(got, "that proves nothing")
				if _, tier := s.state.tierOf(blockedDst, s.now); tier == "" {
					t.Errorf("%+v: no longer in the tunnel", c)
				}
				continue
			}
			s.wantOne(got, ActionRemoveIP, "", ReasonWorksDirectly, 0)
			s.wantTier(blockedDst, "")
			if !candidateOK(s.state, blockedDst, s.now) {
				t.Errorf("%+v: kept from being accused again", c)
			}
		}
	}
}

func TestClrChecked_TCPKnowsNothingAboutQUIC(t *testing.T) {
	s := newCheckSim(t)
	s.probation(blockedDst)
	s.state.accuse(s.cfg, directConn{Flow: leaving(udpFlow(443, 20, 20000, 5, 5000))}, ReasonLateStall, s.now)
	s.tick()
	if len(s.asked) != 1 {
		t.Fatalf("setup: asked %+v", s.asked)
	}
	s.wantNothing(s.answer(s.asked[0], directpath.Works, "site.example", true), "QUIC may be blocked all the same")
	s.wantTier(blockedDst, TierProbation)
}

// Cleared, and accused again: then our own connections are missing something,
// and it is the tunnel that decides.
func TestClrChecked_ClearedOnlyOnce(t *testing.T) {
	s := newCheckSim(t)
	clear := func() []Action { return s.answer(s.accuse(ReasonTCPStall), directpath.Works, "site.example", true) }
	s.wantOne(clear(), ActionRemoveIP, "", ReasonWorksDirectly, 0)
	s.now = s.now.Add(time.Hour)
	s.tick()
	s.wantNothing(clear(), "cleared an hour ago")
	s.wantOne(s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30)), ActionAddIP, TierConfirmed, ReasonJudgedGood, s.cfg.OKTTL)

	// A day later it is a new story.
	s.state.drop(blockedDst)
	s.now = s.now.Add(clearedFor - time.Hour)
	s.tick()
	s.wantOne(clear(), ActionRemoveIP, "", ReasonWorksDirectly, 0)
}

// A check of one connection is under way when another one, to the other port, is
// refused. That takes a check of its own.
func TestClrChecked_AccusedOfSomethingElseByNow(t *testing.T) {
	s := newCheckSim(t)
	s.tick(frozenDownload(10))
	_, asked := s.idle(3*time.Second, frozenDownload(19))
	if len(asked) != 1 {
		t.Fatalf("setup: asked %+v", asked)
	}
	refused := leaving(tcpFlow("CLOSE", 4, 1000, 2, 112))
	refused.SPort, refused.DPort = 40100, 80
	if got := s.tick(frozenDownload(19), refused, elsewhere(1)); len(got) == 0 || got[0].Reason != ReasonClosedNoReply || len(s.asked) != 0 {
		t.Fatalf("setup: actions = %+v, asked = %+v", got, s.asked)
	}
	s.wantNothing(s.answer(asked[0], directpath.Works, "site.example", true), "that was port 443")
	s.wantTier(blockedDst, TierProbation)
	s.tick(elsewhere(2))
	if len(s.asked) != 1 || s.asked[0].Flow.DPort != 80 || s.asked[0].Name != "" {
		t.Errorf("asked %+v, want a check of port 80", s.asked)
	}
}

func TestClrChecked_UnclearOnProbation(t *testing.T) {
	s := newCheckSim(t)
	a := s.accuse(ReasonTCPStall)
	s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000)), "the check has the last word")
	// It has nothing to say, so the answer counts as it would have without one.
	s.wantOne(s.answer(a, directpath.Unknown, "", false), ActionAddIP, TierConfirmed, ReasonJudgedGood, s.cfg.OKTTL)

	s = newCheckSim(t)
	a = s.accuse(ReasonTCPStall)
	for i := 0; i < 3; i++ {
		s.wantNothing(s.answer(a, directpath.Unknown, "", false), "no opinion")
		_, asked := s.idle(pauseProbation[0]+time.Second, elsewhere(40+i))
		if want := i < 2; (len(asked) == 1) != want {
			t.Fatalf("after %d tries: asked %+v, want another one: %v", i+1, asked, want)
		}
	}
	s.wantTier(blockedDst, TierProbation)
}

// Nobody waits forever for a check.
func TestClrJudge_WaitsForTheCheckButNotForever(t *testing.T) {
	s := newCheckSim(t)
	s.accuse(ReasonTCPStall)
	begun := s.now
	for i := uint64(3); ; i++ {
		got := s.tick(toward(answeredFlow(i), blockedDst, 41000), elsewhere(int(30+i)))
		if len(got) == 0 && s.now.Sub(begun) < holdVerdict {
			continue
		}
		s.wantOne(got, ActionAddIP, TierConfirmed, ReasonJudgedGood, s.cfg.OKTTL)
		if waited := s.now.Sub(begun); waited != holdVerdict {
			t.Errorf("confirmed after %v, want %v", waited, holdVerdict)
		}
		return
	}
}

// --- confirmed addresses ---

func TestClrCheck_ConfirmedAreCheckedNowAndThen(t *testing.T) {
	s := newCheckSim(t)
	a := s.accuse(ReasonTCPStall)
	s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30))
	s.answer(a, directpath.NoAnswer, "site.example", true)
	s.wantTier(blockedDst, TierConfirmed)

	used := uint64(3)
	use := func() []Action { // one more answer through the tunnel
		used++
		for _, a := range s.tick(toward(answeredFlow(used), blockedDst, 41000), elsewhere(int(30+used))) {
			if a.Reason != ReasonOKRefresh {
				t.Fatalf("action = %+v, want nothing new", a)
			}
		}
		return s.asked
	}
	for i, wait := range []time.Duration{s.cfg.ProvenTTL, s.cfg.OKTTL / 2, s.cfg.OKTTL / 2} {
		if asked := use(); len(asked) != 0 {
			t.Fatalf("time %d: asked %+v right after the last check", i+1, asked)
		}
		s.now = s.now.Add(wait - 2*time.Minute)
		s.state.OK[0].add(blockedDst, s.now, s.cfg.OKTTL) // kept alive by its use
		if asked := use(); len(asked) != 0 {
			t.Fatalf("time %d: asked %+v before %v were over", i+1, asked, wait)
		}
		if _, asked := s.idle(3*time.Minute, toward(answeredFlow(used), blockedDst, 41000)); len(asked) != 0 {
			t.Fatalf("time %d: asked %+v about an address that nobody uses", i+1, asked)
		}
		asked := use()
		if len(asked) != 1 || asked[0].Name != "site.example" || !asked[0].NameSure || asked[0].Flow.DPort != 443 {
			t.Fatalf("time %d: asked %+v, want a check under the name that was blocked", i+1, asked)
		}
		if i < 2 {
			s.wantNothing(s.answer(asked[0], directpath.Frozen, "site.example", true), "still blocked")
		} else {
			s.wantOne(s.answer(asked[0], directpath.Works, "site.example", true), ActionRemoveIP, "", ReasonWorksDirectly, 0)
		}
	}
}

// As long as the checks say that it is blocked, there is no need to try the
// direct path at the client's expense: see maxOKLifetime.
func TestClrChecked_AProvenAddressStays(t *testing.T) {
	for _, proven := range []bool{true, false} {
		s := newCheckSim(t)
		a := s.accuse(ReasonTCPStall)
		s.answer(a, directpath.NoAnswer, "site.example", true)
		s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30))
		s.wantTier(blockedDst, TierConfirmed)
		for i := uint64(4); i < 4+20*8; i++ { // in use for a week, an answer every hour
			s.now = s.now.Add(time.Hour)
			s.tick(toward(answeredFlow(i), blockedDst, 41000))
			for _, a := range s.asked {
				if proven {
					s.answer(a, directpath.Frozen, "site.example", true)
				} else {
					s.answer(a, directpath.Unknown, "site.example", true)
				}
			}
			if _, tier := s.state.tierOf(blockedDst, s.now); tier == "" {
				if proven {
					t.Errorf("lapsed after %d hours though it is known to be blocked", i-3)
				}
				break
			}
		}
		if _, tier := s.state.tierOf(blockedDst, s.now); !proven && tier != "" {
			t.Error("kept past its lifetime with nothing to show for it")
		}
	}
}

// --- the rest ---

func TestClrChecked_TooLate(t *testing.T) {
	// Excluded by the operator in the meantime.
	s := newCheckSim(t)
	a := s.accuse(ReasonTCPStall)
	s.cfg.UserExcluded = func(ip string) bool { return ip == blockedDst }
	ClrPurgeExcluded(s.cfg, s.state, s.now)
	s.wantNothing(s.answer(a, directpath.Frozen, "", false), "the operator has decided")
	s.wantTier(blockedDst, "")
	if len(s.state.checks) != 0 || len(s.state.checking) != 0 {
		t.Errorf("still remembered: %+v, %+v", s.state.checks, s.state.checking)
	}

	// The tunnel has failed it by now, so there is nothing to offer.
	s = newCheckSim(t)
	a = s.accuse(ReasonTCPStall)
	s.state.drop(blockedDst)
	s.state.Cooldown[0].add(blockedDst, s.now, time.Minute)
	s.wantNothing(s.answer(a, directpath.Frozen, "", false), "the tunnel does not help")
	s.wantTier(blockedDst, "")
}

func TestExpire_ForgetsChecks(t *testing.T) {
	s := newCheckSim(t)
	s.answer(s.accuse(ReasonTCPStall), directpath.Works, "site.example", true)
	s.now = s.now.Add(clearedFor - time.Minute)
	s.tick()
	if len(s.state.checks) != 1 {
		t.Fatalf("checks = %+v, want it remembered that the address was cleared", s.state.checks)
	}
	if len(s.state.idle) != 0 {
		t.Errorf("idle = %+v, want that forgotten long ago", s.state.idle)
	}
	s.now = s.now.Add(2 * time.Minute)
	s.tick()
	if len(s.state.checks) != 0 {
		t.Errorf("checks = %+v, want them forgotten", s.state.checks)
	}
}
