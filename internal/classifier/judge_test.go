package classifier

import (
	"testing"
	"time"
)

// --- what conntrack shows of a connection that went through the tunnel ---

// tunnelled is f as our REDIRECT leaves it: answered from xray's own port.
func tunnelled(f Flow) Flow {
	f.RSPort = testRedirectPort
	return f
}

func toward(f Flow, dst string, sport uint) Flow {
	f.Dst, f.SPort = dst, sport
	return f
}

// waitingFlow has sent its ClientHello and got xray's SYN-ACK and ACK back --
// which it gets whether or not anything answers behind xray.
func waitingFlow() Flow { return tunnelled(tcpFlow("ESTABLISHED", 3, 60+52+569, 2, 60+52)) }

// answeredFlow is the same connection with n full packets of data on top.
func answeredFlow(n uint64) Flow {
	return tunnelled(tcpFlow("ESTABLISHED", 3+n/2, 60+52+569+52*(n/2), 2+n, 60+52+1492*n))
}

const otherDst = "5.6.7.8"

// download is somebody else's transfer through the tunnel at the i-th look: the
// proof that the tunnel works.
func download(i int) Flow { return toward(answeredFlow(uint64(10+10*i)), otherDst, 50000) }

// judgeSim looks at conntrack twice a second, the way the daemon does.
type judgeSim struct {
	t      *testing.T
	cfg    *Config
	state  *State
	now    time.Time
	n      int      // looks so far
	lapsed []Lapsed // at the latest tick
}

// newJudgeSim returns one that has been running for a while: see
// TestLook_TheFirstOneShowsNoSignsOfLife for what is different about a start.
func newJudgeSim(t *testing.T) *judgeSim {
	s := &judgeSim{t: t, cfg: testConfig(), state: NewState(), now: time.Now()}
	s.state.look(s.cfg, nil, s.now)
	return s
}

func (s *judgeSim) look(flows ...Flow) []Action {
	s.now = s.now.Add(classifyIntervalForTest)
	s.n++
	return ClrJudge(s.cfg, s.state, flows, s.now)
}

// tick is a look by every pass, in the daemon's order.
func (s *judgeSim) tick(flows ...Flow) []Action {
	s.now = s.now.Add(classifyIntervalForTest)
	s.n++
	got := ClrFast(s.cfg, s.state, flows, s.now)
	got = append(got, ClrSoft(s.cfg, s.state, flows, s.now)...)
	got = append(got, ClrJudge(s.cfg, s.state, flows, s.now)...)
	s.lapsed = s.state.Expire(s.now)
	return got
}

// run looks for d and returns everything that was decided. A nil flow list
// from at means an empty conntrack.
func (s *judgeSim) run(d time.Duration, at func(i int) []Flow) []Action {
	var got []Action
	for end := s.now.Add(d); s.now.Before(end); {
		got = append(got, s.look(at(s.n)...)...)
	}
	return got
}

func (s *judgeSim) probation(dst string) {
	s.state.Test[0].add(dst, s.now, s.cfg.TestTTL)
	s.state.doubts[dst] = doubt{begun: s.now}
}

func (s *judgeSim) wantTier(dst string, want Tier) {
	s.t.Helper()
	if _, tier := s.state.tierOf(dst, s.now); tier != want {
		s.t.Errorf("tier of %s = %q, want %q", dst, tier, want)
	}
}

func (s *judgeSim) wantNothing(got []Action, why string) {
	s.t.Helper()
	if len(got) != 0 {
		s.t.Errorf("actions = %+v, want none: %s", got, why)
	}
}

// --- evidence ---

// Lines of a real router (KeeneticOS, 2026-12-27), addresses replaced. The
// source port of the replies is xray's: that is the redirect.
func TestEvidence_RealTunnelledConnections(t *testing.T) {
	cfg := testConfig()
	const tail = " [ASSURED] mark=268434090 nmark=0 sc=0 ifl=33 mac=02:00:00:00:00:01 slan attrs= use=2"
	for _, line := range []string{
		"ipv4     2 tcp      6 111 TIME_WAIT src=192.168.1.5 dst=198.51.100.7 sport=61212 dport=443 packets=15 bytes=40232 src=192.168.1.1 dst=192.168.1.5 sport=12080 dport=61212 packets=15 bytes=3677" + tail,
		"ipv4     2 tcp      6 1199 ESTABLISHED src=192.168.1.5 dst=198.51.100.7 sport=61214 dport=443 packets=14 bytes=4530 src=192.168.1.1 dst=192.168.1.5 sport=12080 dport=61214 packets=16 bytes=5352" + tail,
		"ipv4     2 tcp      6 102 TIME_WAIT src=192.168.1.5 dst=198.51.100.9 sport=61220 dport=443 packets=7 bytes=3774 src=192.168.1.1 dst=192.168.1.5 sport=12080 dport=61220 packets=8 bytes=2762" + tail,
	} {
		f, ok := ParseConntrackLine(line)
		if !ok {
			t.Fatalf("does not parse: %s", line)
		}
		if !viaTunnel(cfg, f) || !asked(f) || received(f) < minAnswer || silent(f) {
			t.Errorf("tunnel %v, asked %v, received %d, silent %v for %s", viaTunnel(cfg, f), asked(f), received(f), silent(f), line)
		}
	}

	direct, _ := ParseConntrackLine("ipv4     2 tcp      6 1199 ESTABLISHED src=192.168.1.5 dst=198.51.100.7 sport=61214 dport=443 packets=14 bytes=4530 src=198.51.100.7 dst=203.0.113.20 sport=443 dport=61214 packets=16 bytes=5352" + tail)
	if viaTunnel(cfg, direct) {
		t.Error("a direct connection was taken for a tunnelled one")
	}
	cfg.RedirectPort = 0
	if viaTunnel(cfg, Flow{}) {
		t.Error("with no redirect port known, nothing is tunnelled")
	}
}

func TestEvidence_Weights(t *testing.T) {
	cases := []struct {
		name                    string
		f                       Flow
		asked, silent, answered bool
	}{
		{"just connected", tcpFlow("ESTABLISHED", 2, 60+52, 1, 60), false, true, false},
		{"asked, acknowledged", tcpFlow("ESTABLISHED", 3, 60+52+569, 2, 60+52), true, true, false},
		{"asked in three packets, acknowledged twice", tcpFlow("ESTABLISHED", 5, 60+52+3*1492, 3, 60+2*52), true, true, false},
		{"the same without timestamps", tcpFlow("ESTABLISHED", 3, 52+40+557, 2, 52+40), true, true, false},
		{"a hole reported in the ACKs", tcpFlow("ESTABLISHED", 5, 60+52+3*1492, 3, 60+64+64), true, true, false},
		{"a TLS alert", tcpFlow("ESTABLISHED", 3, 60+52+569, 3, 60+52+59), true, false, false},
		{"a ServerHello", tcpFlow("ESTABLISHED", 3, 60+52+569, 3, 60+52+1492), true, false, true},
		{"a short HTTP answer, no timestamps", tcpFlow("ESTABLISHED", 3, 52+40+160, 3, 52+40+190), true, false, true},
		{"uploading, only ACKs so far", tcpFlow("ESTABLISHED", 400, 400*1492, 201, 60+200*52), true, false, false},
	}
	for _, c := range cases {
		if got := asked(c.f); got != c.asked {
			t.Errorf("%s: asked = %v", c.name, got)
		}
		if got := silent(c.f); got != c.silent {
			t.Errorf("%s: silent = %v", c.name, got)
		}
		if got := received(c.f) >= minAnswer; got != c.answered {
			t.Errorf("%s: answered = %v (received %d)", c.name, got, received(c.f))
		}
	}
}

// --- ClrJudge: probation ---

func TestClrJudge_TestToOK(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.wantNothing(s.look(waitingFlow()), "nothing came back yet")

	got := s.look(answeredFlow(3))
	if len(got) != 1 || got[0].Kind != ActionAddIP || got[0].IP != blockedDst || got[0].TTL != s.cfg.OKTTL ||
		got[0].Tier != TierConfirmed || got[0].Reason != ReasonJudgedGood {
		t.Fatalf("actions = %+v, want the address confirmed", got)
	}
	s.wantTier(blockedDst, TierConfirmed)
	if s.state.Test[0].has(blockedDst, s.now) {
		t.Error("should have left the test tier")
	}
	if !s.state.OKSince[0][blockedDst].Equal(s.now) {
		t.Error("the confirmation should start the entry's lifetime (AR-05)")
	}
}

// A whole request answered between two looks: the connection is first seen
// finished.
func TestClrJudge_AShortConnectionConfirms(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	done := answeredFlow(3)
	done.TCPState = "TIME_WAIT"
	if got := s.look(done); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Errorf("actions = %+v, want the address confirmed", got)
	}
}

// What the old verdict got wrong: xray's own SYN-ACK and ACK were "two reply
// packets", so every address was confirmed the moment somebody connected.
func TestClrJudge_XrayAcceptingIsNotAnAnswer(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.wantNothing(s.run(5*time.Second, func(int) []Flow { return []Flow{waitingFlow()} }), "only xray has replied")
	s.wantTier(blockedDst, TierProbation)
}

// Neither is a direct connection to the same address, however well it does.
func TestClrJudge_DirectConnectionsProveNothing(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.state.OK[0].add(otherDst, s.now, s.cfg.OKRefreshBelow-time.Minute) // due for a refresh
	healthy := func(i int) []Flow {
		a, b := answeredFlow(uint64(5+i)), toward(answeredFlow(uint64(5+i)), otherDst, 40001)
		a.RSPort, b.RSPort = 443, 443
		return []Flow{a, b, udpFlow(443, uint64(9+i), 9000, uint64(9+i), 9000)}
	}
	s.wantNothing(s.run(10*time.Second, healthy), "none of it went through the tunnel")
	s.wantTier(blockedDst, TierProbation)

	s.state.Test[1].add("9.9.9.9", s.now, s.cfg.TestTTL) // put there by its QUIC
	quic := func(i int) []Flow {
		return []Flow{toward(udpFlow(443, uint64(9+i), 9000, uint64(9+i), 9000), "9.9.9.9", 40002)}
	}
	s.wantNothing(s.run(10*time.Second, quic), "QUIC never goes through the tunnel")
	s.wantTier("9.9.9.9", TierProbation)
}

// An address its QUIC put on probation is judged by what the tunnel carries
// for it: TCP.
func TestClrJudge_QUICProbationIsJudgedByTCP(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.state.Test[0], s.state.Test[1] = s.state.Test[1], s.state.Test[0]
	if got := s.look(answeredFlow(3)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Fatalf("actions = %+v, want the address confirmed", got)
	}
	s.wantTier(blockedDst, TierConfirmed)
}

// Data that came before the address was put on probation is no answer to
// anything asked since.
func TestClrJudge_OldDataDoesNotConfirm(t *testing.T) {
	s := newJudgeSim(t)
	idle := []Flow{answeredFlow(20)}
	s.look(idle...)
	s.probation(blockedDst)
	s.wantNothing(s.run(10*time.Second, func(int) []Flow { return idle }), "nothing new arrived")
	if got := s.look(answeredFlow(21)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Errorf("actions = %+v, want new data on the same connection to confirm", got)
	}
}

func TestClrJudge_TestToCooldown(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	stuck := func(i int) []Flow { return []Flow{waitingFlow(), download(i)} }

	// The first look only finds the connection waiting; the clock runs from there.
	s.look(stuck(0)...)
	s.wantNothing(s.run(s.cfg.AnswerWait-classifyIntervalForTest, stuck), "the wait is not over yet")

	got := s.look(stuck(s.n)...)
	if len(got) != 1 || got[0].Kind != ActionRemoveIP || got[0].IP != blockedDst || got[0].Reason != ReasonJudgedFailed {
		t.Fatalf("actions = %+v, want the address out of the redirect set and its connections left alone", got)
	}
	s.wantTier(blockedDst, "")
	if left := s.state.Cooldown[0].at(blockedDst, s.now).Sub(s.now); left != s.cfg.CooldownTTL {
		t.Errorf("cooldown = %v, want %v: the tunnel worked for others all along", left, s.cfg.CooldownTTL)
	}
	if len(s.state.tunnel.waits) != 0 {
		t.Errorf("waits = %v, want them forgotten with the address", s.state.tunnel.waits)
	}
}

// Clients that give up early and try again wait just as long.
func TestClrJudge_WaitsAddUpAcrossConnections(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.run(4*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), download(i)} })
	s.wantNothing(s.run(2*time.Second, func(i int) []Flow { return []Flow{download(i)} }), "nobody is waiting")
	got := s.run(4*time.Second, func(i int) []Flow { return []Flow{toward(waitingFlow(), blockedDst, 40001), download(i)} })
	if len(got) != 1 || got[0].Kind != ActionRemoveIP {
		t.Errorf("actions = %+v, want the probation failed", got)
	}
}

// The loop shares its goroutine with health probes and stands still while the
// redirect is failed open: a gap between two looks is not all waiting.
func TestClrJudge_AHeldUpLoopIsNotAWait(t *testing.T) {
	for gap, want := range map[time.Duration]time.Duration{2 * time.Second: maxLookGap, 30 * time.Second: 0} {
		s := newJudgeSim(t)
		s.probation(blockedDst)
		s.look(waitingFlow())
		s.now = s.now.Add(gap)
		s.wantNothing(s.look(waitingFlow(), download(s.n)), "two looks are no measure of what happened in between")
		if w := s.state.tunnel.waits[blockedDst].total; w != want {
			t.Errorf("waited %v after a gap of %v, want %v", w, gap, want)
		}
	}
}

// A long upload gets nothing but ACKs for minutes. It is not waiting.
func TestClrJudge_AnUploadIsNotSilence(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.state.OK[0].add("9.9.9.9", s.now, s.cfg.OKTTL)
	s.wantNothing(s.run(50*time.Second, func(i int) []Flow {
		n := uint64(20 + 200*i)
		up := tunnelled(tcpFlow("ESTABLISHED", n, n*1492, n/2+1, 60+52*(n/2)))
		return []Flow{up, toward(up, "9.9.9.9", 40001), download(i)}
	}), "the client is sending, not waiting")
}

// --- ClrJudge: an outage is not a verdict ---

// elsewhere is somebody else's transfer past the tunnel at the i-th look: the
// proof that the connection to the provider works.
func elsewhere(i int) Flow {
	return toward(tcpFlow("ESTABLISHED", uint64(9+i), 900, uint64(9+i), uint64(9000+1500*i)), otherDst, 50001)
}

// Who shows that the connection to the provider works, and who does not.
func TestLook_SignsOfLife(t *testing.T) {
	cases := []struct {
		name          string
		before, after Flow // the same connection at two looks
		alive         bool
	}{
		// Proxy0 and its like accept and acknowledge on the router itself.
		{"a connection accepted", tcpFlow("SYN_SENT", 1, 60, 0, 0), tcpFlow("ESTABLISHED", 2, 112, 1, 60), false},
		{"a request acknowledged", tcpFlow("ESTABLISHED", 2, 112, 1, 60), tcpFlow("ESTABLISHED", 3, 681, 2, 112), false},
		{"a request answered", tcpFlow("ESTABLISHED", 3, 681, 2, 112), tcpFlow("ESTABLISHED", 3, 681, 3, 1604), true},
		{"an answer and then an ACK", tcpFlow("ESTABLISHED", 9, 900, 9, 9000), tcpFlow("ESTABLISHED", 12, 1200, 10, 9052), false},
		{"a QUIC reply", udpFlow(443, 1, 1200, 0, 0), udpFlow(443, 1, 1200, 1, 60), true},
		{"a QUIC port used again", udpFlow(443, 9, 9000, 9, 9000), udpFlow(443, 1, 1200, 0, 0), false},
		{"an old reply", tcpFlow("ESTABLISHED", 9, 900, 9, 9000), tcpFlow("ESTABLISHED", 12, 1200, 9, 9000), false},
		{"the same port used again", tcpFlow("ESTABLISHED", 9, 900, 9, 9000), tcpFlow("SYN_SENT", 1, 60, 0, 0), false},
		{"xray accepting a connection", tunnelled(tcpFlow("SYN_SENT", 1, 60, 0, 0)), waitingFlow(), false},
		{"xray asking for a lost packet", waitingFlow(), tunnelled(tcpFlow("ESTABLISHED", 5, 60+52+3*1492, 3, 60+64+64)), false},
		{"data through the tunnel", waitingFlow(), answeredFlow(1), true},
		{"old data through the tunnel", answeredFlow(1), answeredFlow(1), false},
	}
	for _, c := range cases {
		s := newJudgeSim(t)
		s.look(c.before)
		s.look(c.after)
		if alive := s.state.alive().Equal(s.now); alive != c.alive {
			t.Errorf("%s: a sign of life: %v, want %v", c.name, alive, c.alive)
		}
	}
}

// The provider goes down, a site is opened, looks blocked directly and is
// silent through the tunnel. Then everything comes back, the site's answer with
// it. Confirming it now would keep a healthy site in the tunnel for hours.
func TestClrJudge_AnswerAfterAnOutageConfirmsNothing(t *testing.T) {
	s := newJudgeSim(t)
	s.accuse(ReasonSilentSYN, nil)
	s.wantNothing(s.run(30*time.Second, func(int) []Flow { return []Flow{waitingFlow()} }), "with nobody answered, silence is no verdict either")
	s.wantTier(blockedDst, TierProbation)
	s.wantNothing(s.look(answeredFlow(3)), "nothing came back to anyone until now")
	s.wantNothing(s.run(20*time.Second, func(i int) []Flow {
		return []Flow{answeredFlow(uint64(4 + i)), toward(answeredFlow(uint64(3+i)), blockedDst, 40001), download(i)}
	}), "nor does any later answer in this probation")
	s.wantTier(blockedDst, TierProbation)

	// It runs out by itself, and the direct path gets another try.
	s.now = s.now.Add(s.cfg.TestTTL)
	if s.tick(); len(s.lapsed) != 1 || s.lapsed[0].Tier != TierProbation || !s.lapsed[0].InDoubt {
		t.Fatalf("lapsed = %+v, want the probation, answered but in doubt", s.lapsed)
	}
	s.accuse(ReasonSilentSYN, nil)
	s.now = s.now.Add(s.cfg.TestTTL)
	if s.tick(); len(s.lapsed) != 1 || s.lapsed[0].InDoubt {
		t.Fatalf("lapsed = %+v, want the second probation, which got no answer at all", s.lapsed)
	}
}

// An answer in doubt is an answer all the same: what is still waiting after it
// has only just begun to.
func TestClrJudge_AnAnswerInDoubtStartsTheWaitOver(t *testing.T) {
	s := newJudgeSim(t)
	s.accuse(ReasonSilentSYN, nil)
	stuck := func(i int) []Flow { return []Flow{toward(waitingFlow(), blockedDst, 40001), download(i)} }
	s.wantNothing(s.run(4*time.Second, stuck), "still waiting")
	s.wantNothing(s.look(answeredFlow(3), download(s.n)), "it was put on probation while everybody was silent")
	s.wantNothing(s.run(4*time.Second, stuck), "it answered a moment ago")
	s.wantTier(blockedDst, TierProbation)
}

// Only the provider's way abroad goes down, and the tunnel with it: sites at
// home still answer, so the silence of all the others looks like evidence.
func TestClrJudge_AnswerAfterTheTunnelWasDownToo(t *testing.T) {
	s := newJudgeSim(t)
	home := func(i int) []Flow { return []Flow{elsewhere(i)} }
	s.accuse(ReasonSilentSYN, home)
	s.wantNothing(s.run(4*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), elsewhere(i)} }), "still waiting")

	// Another one, opened just before it is over.
	const late = "9.9.9.9"
	s.probation(late)
	s.wantNothing(s.look(waitingFlow(), toward(waitingFlow(), late, 40005), elsewhere(s.n)), "still waiting")
	s.wantNothing(s.look(answeredFlow(3), toward(answeredFlow(3), late, 40005), elsewhere(s.n)), "nothing came through the tunnel until now")
	s.wantTier(blockedDst, TierProbation)
	s.wantTier(late, TierProbation)

	// And one that went on probation a moment after it was over, for the SYNs
	// it had sent before.
	const last = "9.9.9.11"
	s = newJudgeSim(t)
	s.accuse(ReasonSilentSYN, home)
	s.run(4*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), elsewhere(i)} })
	syn := func(op uint64) Flow { return toward(tcpFlow("SYN_SENT", op, 60*op, 0, 0), last, 40007) }
	s.wantNothing(s.tick(waitingFlow(), syn(1), elsewhere(s.n)), "one SYN")
	s.wantNothing(s.tick(waitingFlow(), syn(1), elsewhere(s.n)), "one SYN")
	s.wantNothing(s.tick(answeredFlow(3), syn(2), elsewhere(s.n)), "it is over, and the second SYN did not make it")
	if got := s.tick(answeredFlow(3), syn(2), elsewhere(s.n)); len(got) != 2 {
		t.Fatalf("setup: actions = %+v, want a probation", got)
	}
	s.wantNothing(s.tick(toward(answeredFlow(3), last, 40008), elsewhere(s.n)), "its SYNs were lost with all the others")

	// What is found from now on is judged as ever.
	s.look()
	const next = "9.9.9.10"
	s.probation(next)
	if got := s.look(toward(answeredFlow(3), next, 40006)); len(got) != 1 || got[0].IP != next || got[0].Tier != TierConfirmed {
		t.Errorf("actions = %+v, want %s confirmed", got, next)
	}
}

// The answers have to have come before the last SYN went unanswered. After it,
// they may be the first ones since the connection is back.
func TestClrFast_AnswersAfterTheLastSYNAreNoEvidence(t *testing.T) {
	for _, c := range []struct {
		look int // the only one that shows an answer to somebody else
		sure bool
	}{{-1, false}, {0, true}, {1, true}, {2, false}, {3, false}} {
		s := newJudgeSim(t)
		s.tick(elsewhere(0))
		for i := -1; i <= 3; i++ { // the SYNs show at looks 0 and 2, the promotion is due at look 3
			other := elsewhere(0)
			if i >= c.look {
				other = elsewhere(1)
			}
			flows := []Flow{other}
			if i >= 0 {
				flows = append(flows, accused[ReasonSilentSYN](i))
			}
			if got := s.tick(flows...); (len(got) == 2) != (i == 3) {
				t.Fatalf("setup: look %d: actions = %+v", i, got)
			}
		}
		got := s.tick(toward(answeredFlow(3), blockedDst, 41000))
		if confirmed := len(got) == 1; confirmed != c.sure {
			t.Errorf("somebody else answered at look %d: actions = %+v, want it confirmed: %v", c.look, got, c.sure)
		}
	}
}

// A connection first seen with its SYN repeated already: who was answered
// between the two is anybody's guess.
func TestClrFast_BothSYNsAtOnceHaveNoWitness(t *testing.T) {
	s := newJudgeSim(t)
	for i := 0; i < 4; i++ {
		s.tick(elsewhere(i))
	}
	syns := tcpFlow("SYN_SENT", 2, 120, 0, 0)
	s.wantNothing(s.tick(syns, elsewhere(4)), "a single look")
	if got := s.tick(syns, elsewhere(5)); len(got) != 2 {
		t.Fatalf("setup: actions = %+v, want a probation", got)
	}
	s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000)), "it may have been an outage")
}

// accused are the three ways an address can go silent, tick by tick until it is
// put on probation.
var accused = map[string]func(i int) Flow{
	ReasonSilentSYN: func(i int) Flow { // repeated after 1 s, 3 s
		op := uint64(1)
		if i >= 2 {
			op = 2
		}
		return tcpFlow("SYN_SENT", op, 60*op, 0, 0)
	},
	ReasonTCPStall: func(i int) Flow {
		op := uint64(3 + 2*i)
		return tcpFlow("ESTABLISHED", op, 600*op, 1, 60)
	},
	ReasonLateStall: func(i int) Flow {
		op := uint64(9 + 2*i)
		return tcpFlow("ESTABLISHED", op, 100*op, 6, 5000)
	},
}

// accuse ticks until blockedDst is on probation, with others going on beside it.
func (s *judgeSim) accuse(reason string, others func(i int) []Flow) {
	s.t.Helper()
	for i := 0; i < 20; i++ {
		flows := []Flow{accused[reason](i)}
		if others != nil {
			flows = append(flows, others(i)...)
		}
		if got := s.tick(flows...); len(got) > 0 {
			if got[0].Reason != reason || got[0].IP != blockedDst || got[0].Tier != TierProbation {
				s.t.Fatalf("setup: actions = %+v, want a probation for %s", got, reason)
			}
			return
		}
	}
	s.t.Fatalf("setup: never put on probation for %s", reason)
}

// The DPI lets the connection be made and drops the first request. That the
// address has just accepted it is proof enough of a working connection.
func TestClrJudge_AStallAfterTheHandshakeNeedsNoWitness(t *testing.T) {
	for _, idle := range []time.Duration{0, time.Minute} { // between the handshake and the request
		s := newJudgeSim(t)
		s.tick(tcpFlow("SYN_SENT", 1, 60, 0, 0))
		s.tick(tcpFlow("ESTABLISHED", 2, 112, 1, 60))
		for end := s.now.Add(idle); s.now.Before(end); {
			s.tick(tcpFlow("ESTABLISHED", 2, 112, 1, 60))
		}
		s.accuse(ReasonTCPStall, nil)
		got := s.tick(toward(answeredFlow(3), blockedDst, 41000))
		if confirmed := len(got) == 1 && got[0].Tier == TierConfirmed; confirmed != (idle == 0) {
			t.Errorf("silent %v after the handshake: actions = %+v, want it confirmed: %v", idle, got, idle == 0)
		}
	}
}

// A watch may begin with something harmless -- the last ACK of an answer -- a
// moment before the provider goes down. What others got in between is no
// evidence that this one alone is silent. One of 40 healthy sites with a
// connection open through a 20-second outage was confirmed for it on a bench.
func TestClrJudge_AWatchFromBeforeTheOutage(t *testing.T) {
	s := newJudgeSim(t)
	repeats := []int{7, 8, 10, 13} // looks that show the question repeated, all of them in the outage
	for i := 0; i < 16; i++ {
		f := tcpFlow("ESTABLISHED", 20, 2000, 20, 20000)
		if i >= 1 {
			f.OP++ // the ACK
		}
		for _, r := range repeats {
			if i >= r {
				f.OP, f.OB = f.OP+1, f.OB+600
			}
		}
		if got := s.tick(f, elsewhere(min(i, 5))); len(got) > 0 {
			if got[0].Reason != ReasonLateStall {
				t.Fatalf("setup: look %d: actions = %+v", i, got)
			}
			s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000)), "it went silent together with everybody else")
			return
		}
	}
	t.Fatal("setup: never put on probation")
}

// The first look after a start finds replies in every connection there is. They
// may be hours old: with the internet gone, restarting things is what people do.
func TestLook_TheFirstOneShowsNoSignsOfLife(t *testing.T) {
	for _, name := range []string{"a start", "a long pause"} {
		s := newJudgeSim(t)
		if name == "a start" {
			s.state = NewState()
		} else {
			s.now = s.now.Add(time.Minute)
		}
		s.look(elsewhere(0), download(0))
		if !s.state.alive().IsZero() {
			t.Errorf("after %s: a sign of life in replies nobody knows the age of", name)
		}
		s.look(elsewhere(1), download(0))
		if !s.state.alive().Equal(s.now) {
			t.Errorf("after %s: no sign of life in a new reply", name)
		}
	}
}

// Silence is evidence against an address only if somebody else was getting
// answers meanwhile. Otherwise it is what an outage looks like, or a client
// alone at home with a blocked site.
func TestClrJudge_WhatElseWasGoingOn(t *testing.T) {
	excluded := "7.7.7.7"
	cases := []struct {
		name   string
		others func(i int) []Flow
		sure   bool
	}{
		{"nothing", nil, false},
		{"a download past the tunnel", func(i int) []Flow {
			return []Flow{toward(tcpFlow("ESTABLISHED", uint64(9+i), 900, uint64(9+i), uint64(9000+1500*i)), otherDst, 50000)}
		}, true},
		{"the same from an address that is never classified", func(i int) []Flow {
			return []Flow{toward(tcpFlow("ESTABLISHED", uint64(9+i), 900, uint64(9+i), uint64(9000+1500*i)), excluded, 50000)}
		}, true},
		{"new connections that work", func(i int) []Flow {
			return []Flow{toward(tcpFlow("ESTABLISHED", 3, 681, 3, 1604), otherDst, uint(50000+i))}
		}, true},
		{"new connections accepted, perhaps by the router itself", func(i int) []Flow {
			return []Flow{toward(tcpFlow("ESTABLISHED", 3, 681, 2, 112), otherDst, uint(50000+i))}
		}, false},
		{"QUIC", func(i int) []Flow {
			return []Flow{toward(udpFlow(443, uint64(9+i), 9000, uint64(9+i), 9000), otherDst, 50000)}
		}, true},
		{"a download through the tunnel", func(i int) []Flow { return []Flow{download(i)} }, true},

		{"a connection answered earlier", func(int) []Flow {
			return []Flow{toward(tcpFlow("ESTABLISHED", 9, 900, 9, 9000), otherDst, 50000)}
		}, false},
		{"an upload that only xray acknowledges", func(i int) []Flow {
			n := uint64(20 + 20*i)
			return []Flow{toward(tunnelled(tcpFlow("ESTABLISHED", n, 1492*n, n, 52*n+8)), otherDst, 50000)}
		}, false},
		{"another site just as silent", func(i int) []Flow {
			return []Flow{toward(accused[ReasonTCPStall](i), excluded, 50000)}
		}, false},
		{"the router's own web page", func(i int) []Flow {
			return []Flow{toward(tcpFlow("ESTABLISHED", uint64(9+i), 900, uint64(9+i), uint64(9000+1500*i)), "192.168.1.1", 50000)}
		}, false},
	}
	for _, c := range cases {
		for reason := range accused {
			t.Run(c.name+"/"+reason, func(t *testing.T) {
				s := newJudgeSim(t)
				s.cfg.UserExcluded = userExcludeAddrs(excluded)

				// All of it has been there for a while. Only what is new counts.
				var old []Flow
				if reason == ReasonTCPStall {
					old = append(old, tcpFlow("ESTABLISHED", 2, 112, 1, 60)) // connected, not used yet
				}
				if c.others != nil {
					old = append(old, c.others(0)...)
				}
				for end := s.now.Add(2 * s.cfg.ProofWindow); s.now.Before(end); {
					s.tick(old...)
				}

				var others func(i int) []Flow
				if c.others != nil {
					others = func(i int) []Flow { return c.others(i + 1) }
				}
				s.accuse(reason, others)
				got := s.tick(toward(answeredFlow(3), blockedDst, 41000))
				if confirmed := len(got) == 1 && got[0].Tier == TierConfirmed; confirmed != c.sure || (!c.sure && len(got) != 0) {
					t.Errorf("answered through the tunnel: actions = %+v, want it confirmed: %v", got, c.sure)
				}
			})
		}
	}
}

// A reset cannot come from an outage.
func TestClrJudge_AResetNeedsNoWitness(t *testing.T) {
	s := newJudgeSim(t)
	if got := s.tick(tcpFlow("CLOSE", 3, 681, 2, 100)); len(got) != 2 || got[0].Reason != ReasonClosedNoReply {
		t.Fatalf("setup: actions = %+v, want a probation", got)
	}
	if got := s.tick(answeredFlow(3)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Errorf("actions = %+v, want the address confirmed", got)
	}
}

// Somebody alone at home opens a blocked site. Nobody can vouch for the
// connection, so the first probation runs out; the direct path fails once more,
// the tunnel helps once more, and that settles it.
func TestClrJudge_TheSecondAnswerInARowCounts(t *testing.T) {
	for _, pause := range []time.Duration{0, 10 * time.Minute, 20 * time.Minute} {
		s := newJudgeSim(t)
		s.accuse(ReasonSilentSYN, nil)
		for i := 0; i < 10; i++ {
			s.wantNothing(s.tick(toward(answeredFlow(uint64(3+i)), blockedDst, 41000)), "one probation, one answer")
		}
		s.now = s.now.Add(s.cfg.TestTTL + pause)
		s.tick()
		s.wantTier(blockedDst, "")

		s.accuse(ReasonSilentSYN, nil)
		got := s.tick(toward(answeredFlow(3), blockedDst, 41001))
		want := pause <= 10*time.Minute // later than that it is a new story
		if confirmed := len(got) == 1 && got[0].Tier == TierConfirmed; confirmed != want {
			t.Errorf("a second time %v after the first: actions = %+v, want it confirmed: %v", pause, got, want)
		}
	}
}

// The first answer counts only if it did come: a dead server is not confirmed
// for having been tried twice.
func TestClrJudge_ASilentFirstTryDoesNotCount(t *testing.T) {
	s := newJudgeSim(t)
	s.accuse(ReasonSilentSYN, nil)
	if got := s.run(10*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), elsewhere(i)} }); len(got) != 1 || got[0].Reason != ReasonJudgedFailed {
		t.Fatalf("setup: actions = %+v, want the probation failed", got)
	}
	s.now = s.now.Add(s.cfg.CooldownOKTTL)
	s.accuse(ReasonSilentSYN, nil)
	s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41001)), "the first answer it has ever given")
}

// The page that was opened then goes on using its connection through the tunnel
// for as long as it likes. The direct path gets its second try only afterwards.
func TestClrJudge_ADoubtLivesAsLongAsItsConnection(t *testing.T) {
	s := newJudgeSim(t)
	s.accuse(ReasonSilentSYN, nil)
	for i := uint64(0); i < 40; i++ {
		s.wantNothing(s.tick(toward(answeredFlow(3+i), blockedDst, 41000)), "in doubt, then in no tier")
		s.now = s.now.Add(time.Minute)
	}
	s.wantTier(blockedDst, "")
	s.accuse(ReasonSilentSYN, nil)
	if got := s.tick(toward(answeredFlow(3), blockedDst, 41001)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Errorf("actions = %+v, want the address confirmed", got)
	}
}

// Others were answered since the client's previous packet, but long before the
// one that got no answer: the outage may have begun in between.
func TestState_WitnessesGoStale(t *testing.T) {
	s := newJudgeSim(t)
	at := func(ago time.Duration) time.Time { return s.now.Add(-ago) }
	for _, c := range []struct {
		before, heard, sent time.Duration
		want                bool
	}{
		{time.Second, time.Second, 0, true},
		{time.Minute, time.Second, 0, true},
		{time.Minute, s.cfg.ProofWindow, 0, true},
		{time.Minute, s.cfg.ProofWindow + classifyIntervalForTest, 0, false},
		{time.Second, 2 * time.Second, 0, false},
	} {
		d := directConn{directFlow: directFlow{before: at(c.before), heard: at(c.heard), sent: at(c.sent)}}
		if got := s.state.witnessed(s.cfg, d); got != c.want {
			t.Errorf("packets %v and %v ago, others answered %v ago: witnessed = %v", c.before, c.sent, c.heard, got)
		}
	}
}

// At a start nobody knows how long ago the address accepted the connection.
func TestClrSoft_AStallFoundAtAStartIsInDoubt(t *testing.T) {
	s := newJudgeSim(t)
	s.state = NewState()
	stalled := func(i int) Flow { return accused[ReasonTCPStall](i) }
	s.wantNothing(s.tick(stalled(1)), "a single look")
	if got := s.tick(stalled(2)); len(got) != 2 || got[0].Reason != ReasonTCPStall {
		t.Fatalf("setup: actions = %+v, want a probation", got)
	}
	s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000)), "it may have been an outage")
}

func TestClrJudge_ForgetsDoubts(t *testing.T) {
	s := newJudgeSim(t)
	s.accuse(ReasonSilentSYN, nil)
	s.tick(toward(answeredFlow(3), blockedDst, 41000))
	s.now = s.now.Add(s.cfg.TestTTL)
	s.tick()
	if len(s.state.doubts) != 1 {
		t.Fatalf("doubts = %v, want the answer remembered past the probation", s.state.doubts)
	}
	s.now = s.now.Add(secondTry)
	s.tick()
	if len(s.state.doubts) != 0 {
		t.Errorf("doubts = %v, want them forgotten", s.state.doubts)
	}

	others := func(i int) []Flow { return []Flow{download(i)} }
	s.accuse(ReasonSilentSYN, others)
	s.tick(toward(answeredFlow(3), blockedDst, 41002))
	s.wantTier(blockedDst, TierConfirmed)
	if len(s.state.doubts) != 0 {
		t.Errorf("doubts = %v after the verdict, want none", s.state.doubts)
	}
}

// The same wait with the tunnel answering others is just a slow site.
func TestClrJudge_ASlowSiteIsConfirmed(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.wantNothing(s.run(5*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), download(i)} }), "still waiting")
	if got := s.look(answeredFlow(3), download(s.n)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Errorf("actions = %+v, want the address confirmed", got)
	}
}

func TestClrJudge_FailureWithTheTunnelDownGetsTheShortCooldown(t *testing.T) {
	s := newJudgeSim(t)
	// The last sign of life from the tunnel.
	s.look(download(0))
	s.probation(blockedDst)
	got := s.run(s.cfg.AnswerWait+time.Second, func(i int) []Flow { return []Flow{waitingFlow(), download(0), elsewhere(i)} })
	if len(got) != 1 || got[0].Kind != ActionRemoveIP || got[0].Reason != ReasonJudgedFailed {
		t.Fatalf("actions = %+v, want the address out of the redirect set", got)
	}
	if left := s.state.Cooldown[0].at(blockedDst, s.now).Sub(s.now); left > s.cfg.CooldownOKTTL {
		t.Errorf("cooldown = %v, want at most %v: the tunnel may well have been down", left, s.cfg.CooldownOKTTL)
	}
}

// Confirmed addresses are in use when the provider goes down. They must still
// be there when it comes back, also when their own connections are slower to
// recover than somebody else's.
func TestClrJudge_AnOutageKeepsConfirmedAddresses(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKTTL)
	s.look(download(0))
	s.wantNothing(s.run(time.Minute, func(int) []Flow { return []Flow{waitingFlow(), download(0)} }), "everything is silent")
	s.wantNothing(s.run(time.Minute, func(i int) []Flow { return []Flow{waitingFlow(), download(0), elsewhere(i)} }), "everything in the tunnel is")
	s.wantNothing(s.run(7*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), download(i)} }), "it has only just come back")
	s.wantNothing(s.look(answeredFlow(3), download(s.n)), "and there it is")
	s.wantTier(blockedDst, TierConfirmed)
	if w := s.state.tunnel.waits[blockedDst]; w.total != 0 {
		t.Errorf("wait = %+v after an answer, want none", w)
	}
}

// --- ClrJudge: confirmed ---

func TestClrJudge_OKFailsWhileTheTunnelWorks(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKTTL)
	s.state.OKSince[0][blockedDst] = s.now.Add(-time.Hour)
	stuck := func(i int) []Flow { return []Flow{waitingFlow(), download(i)} }
	s.look(stuck(0)...)
	s.wantNothing(s.run(s.cfg.OKAnswerWait-classifyIntervalForTest, stuck), "not long enough")

	got := s.look(stuck(s.n)...)
	if len(got) != 1 || got[0].Kind != ActionRemoveIP || got[0].Reason != ReasonOKFailed {
		t.Fatalf("actions = %+v, want the address dropped", got)
	}
	s.wantTier(blockedDst, "")
	if left := s.state.Cooldown[0].at(blockedDst, s.now).Sub(s.now); left != s.cfg.CooldownOKTTL {
		t.Errorf("cooldown = %v, want %v", left, s.cfg.CooldownOKTTL)
	}
	// AR-05: a later, unrelated promotion must not inherit the old clock.
	if _, tracked := s.state.OKSince[0][blockedDst]; tracked {
		t.Error("OKSince should have been cleared when the entry left the ok tier")
	}
}

func TestClrJudge_AnAnswerStartsTheWaitOver(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKTTL)
	for round := uint64(0); round < 5; round++ {
		s.wantNothing(s.run(6*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), download(i)} }), "it keeps answering")
		s.wantNothing(s.look(waitingFlow(), toward(answeredFlow(3+round), blockedDst, 40001), download(s.n)), "it answered")
	}
	s.wantTier(blockedDst, TierConfirmed)
}

func TestClrJudge_OKRefreshedNearExpiry(t *testing.T) {
	s := newJudgeSim(t)
	// Add with a TTL just inside OKRefreshBelow(3h) of expiring.
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKRefreshBelow-time.Minute)
	s.wantNothing(s.look(waitingFlow()), "a connection alone is no reason")

	got := s.look(answeredFlow(3))
	if len(got) != 1 || got[0].Kind != ActionAddIP || got[0].Reason != ReasonOKRefresh || got[0].TTL != s.cfg.OKTTL {
		t.Fatalf("actions = %+v, want a refresh", got)
	}
	if left := s.state.OK[0].at(blockedDst, s.now).Sub(s.now); left != s.cfg.OKTTL {
		t.Errorf("expiry = %v from now, want it pushed back out to OKTTL", left)
	}
}

func TestClrJudge_OKNotYetDueForRefresh(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKTTL) // fresh, nowhere near expiring
	s.wantNothing(s.look(answeredFlow(3)), "not due for a refresh yet")
}

// TestAR05_OKRefreshStopsAtMaxLifetime is the regression test for AR-05:
// without a lifetime cap, a destination with recurring healthy traffic
// gets its OKTTL refreshed indefinitely -- every refresh lands inside
// OKRefreshBelow of the next expiry, so it never reaches one -- and so
// never gets a chance to be tried DIRECT again even long after whatever
// originally blocked it stopped applying. Once OKSince shows the entry
// has already lived past maxOKLifetime (here forced by seeding OKSince
// in the past), the same otherwise-refreshable healthy flow must no
// longer extend it.
func TestAR05_OKRefreshStopsAtMaxLifetime(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKRefreshBelow-time.Minute) // due for a refresh on its own terms
	expiry := s.state.OK[0][blockedDst]
	s.state.OKSince[0][blockedDst] = s.now.Add(-maxOKLifetime(s.cfg)) // already at the cap

	s.wantNothing(s.look(answeredFlow(3)), "the entry is past its max lifetime")
	if got := s.state.OK[0][blockedDst]; !got.Equal(expiry) {
		t.Errorf("expiry moved by %v, want it left untouched", got.Sub(expiry))
	}
}

// TestAR05_OKRefreshStillWorksWellWithinLifetime is the negative
// counterpart: a freshly-promoted entry due for a normal refresh must
// still refresh normally, confirming the cap doesn't just disable
// refreshing altogether.
func TestAR05_OKRefreshStillWorksWellWithinLifetime(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKRefreshBelow-time.Minute)
	s.state.OKSince[0][blockedDst] = s.now // just started
	if got := s.look(answeredFlow(3)); len(got) != 1 || got[0].Kind != ActionAddIP {
		t.Fatalf("actions = %+v, want a refresh -- well within the lifetime cap", got)
	}
}

// TestAR05_OKSinceBackfillsForUntrackedEntry covers an OK entry that
// was reloaded from disk (OKSince isn't
// persisted, see State's own doc comment): the first refresh touch
// should start its clock from now, not treat it as already at the cap.
func TestAR05_OKSinceBackfillsForUntrackedEntry(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKRefreshBelow-time.Minute) // no OKSince entry at all
	if got := s.look(answeredFlow(3)); len(got) != 1 || got[0].Kind != ActionAddIP {
		t.Fatalf("actions = %+v, want a refresh -- an untracked entry must not be treated as already expired", got)
	}
	if got := s.state.OKSince[0][blockedDst]; !got.Equal(s.now) {
		t.Errorf("OKSince = %v, want backfilled to %v", got, s.now)
	}
}

// --- ClrJudge: whose connection counts ---

// TestAR01_PromotionIsNotJudgedByItsOwnConnection: adaptiveRouteClassifyLoop
// runs ClrFast, ClrSoft and ClrJudge back to back on one look at conntrack. The
// connection that has just put an address on probation is still there, still
// direct, and the ipset does not even hold the address yet.
func TestAR01_PromotionIsNotJudgedByItsOwnConnection(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	stalled := []Flow{tcpFlow("ESTABLISHED", 5, 1000, 2, 112)}
	if got := clrSoftTwice(t, cfg, state, stalled, now); len(got) != 2 {
		t.Fatalf("ClrSoft actions = %+v, want a TCP-STALL promotion", got)
	}
	for i := 0; i < 20; i++ {
		if got := ClrJudge(cfg, state, stalled, now.Add(time.Duration(i)*classifyIntervalForTest)); len(got) != 0 {
			t.Fatalf("look %d: actions = %+v, want none", i, got)
		}
	}
	if !state.Test[0].has(blockedDst, now) {
		t.Error("dst should remain in the test tier")
	}
}

// TestAR02_AnAnswerProtectsTheAddressFromItsStuckConnections: State is keyed
// by destination alone, so connections to :443 and :80 share one entry, and one
// that is stuck must not cost the address what another proves. Both orders,
// since conntrack's own means nothing.
func TestAR02_AnAnswerProtectsTheAddressFromItsStuckConnections(t *testing.T) {
	for name, tier := range map[string]Tier{"probation": TierProbation, "confirmed": TierConfirmed} {
		for _, stuckFirst := range []bool{true, false} {
			s := newJudgeSim(t)
			if tier == TierProbation {
				s.probation(blockedDst)
			} else {
				s.state.OK[0].add(blockedDst, s.now, s.cfg.OKTTL)
			}
			got := s.run(30*time.Second, func(i int) []Flow {
				stuck := toward(waitingFlow(), blockedDst, 40001)
				stuck.DPort = 80
				busy := answeredFlow(uint64(3 + 2*i))
				if stuckFirst {
					return []Flow{stuck, busy}
				}
				return []Flow{busy, stuck}
			})
			for _, a := range got {
				if a.Kind == ActionRemoveIP {
					t.Errorf("%s, stuck first %v: actions = %+v, want no RemoveIP", name, stuckFirst, got)
				}
			}
			s.wantTier(blockedDst, TierConfirmed)
		}
	}
}

// Addresses redirected by something else (a promoted block, l7sni) have no
// entry to judge; their traffic only shows that the tunnel works.
func TestClrJudge_IgnoresUntrackedDestination(t *testing.T) {
	s := newJudgeSim(t)
	s.wantNothing(s.run(20*time.Second, func(i int) []Flow { return []Flow{waitingFlow(), download(i)} }), "JUDGE is not tracking it")
	if len(s.state.tunnel.waits) != 0 {
		t.Errorf("waits = %v, want none kept for untracked destinations", s.state.tunnel.waits)
	}
}

// TestClrJudge_NonWebFlowCannotRefreshOK: a torrent peer's traffic to an
// address promoted earlier must not keep renewing its TTL, or an old mistake
// would never expire.
func TestClrJudge_NonWebFlowCannotRefreshOK(t *testing.T) {
	s := newJudgeSim(t)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKRefreshBelow-time.Minute) // due for refresh
	f := answeredFlow(3)
	f.DPort = 6881
	s.wantNothing(s.look(f), "a non-web flow must not refresh")
}

func TestClrJudge_ForgetsConnectionsThatAreGone(t *testing.T) {
	s := newJudgeSim(t)
	s.probation(blockedDst)
	s.look(waitingFlow(), download(0))
	s.look(waitingFlow(), download(1))
	if len(s.state.tunnel.flows) != 2 || len(s.state.tunnel.waits) != 1 {
		t.Fatalf("setup: flows = %v, waits = %v", s.state.tunnel.flows, s.state.tunnel.waits)
	}
	s.now = s.now.Add(s.cfg.TestTTL)
	s.look()
	if len(s.state.tunnel.flows) != 0 || len(s.state.tunnel.waits) != 0 {
		t.Errorf("flows = %v, waits = %v, want nothing left", s.state.tunnel.flows, s.state.tunnel.waits)
	}
}

// The second time has to be the client trying again. A connection whose
// conntrack entry could not be deleted goes on asking into the same silence
// when the probation is over, and that is the first stall still, not another.
func TestClrJudge_OneQUICConnectionIsNotTwoStalls(t *testing.T) {
	s := newJudgeSim(t)
	op := uint64(20)
	quic := func(sport uint) Flow {
		op++ // the client goes on asking
		f := udpFlow(443, op, 100*op, 20, 20000)
		f.SPort = sport
		return f
	}
	stall := func(sport uint) {
		t.Helper()
		for i := 0; i < 400; i++ {
			if got := s.tick(quic(sport), download(s.n)); len(got) > 0 {
				if got[0].Reason != ReasonLateStall || got[0].Tier != TierProbation {
					t.Fatalf("setup: actions = %+v, want a probation for a late stall", got)
				}
				return
			}
		}
		t.Fatal("setup: the stall was never noticed")
	}
	viaTunnel := func(n uint64) Flow { return toward(answeredFlow(n), blockedDst, 41000) }
	lapse := func(sport uint) {
		t.Helper()
		for end := s.now.Add(s.cfg.TestTTL); s.now.Before(end); {
			s.tick(quic(sport), download(s.n))
		}
		s.wantTier(blockedDst, "")
	}

	stall(40000)
	s.wantNothing(s.tick(quic(40000), viaTunnel(3), download(s.n)), "the first time its TCP answers through the tunnel")
	lapse(40000)

	// The same connection, still there, still unanswered.
	stall(40000)
	s.wantNothing(s.tick(quic(40000), viaTunnel(6), download(s.n)), "the same connection stalling on")
	s.wantTier(blockedDst, TierProbation)
	lapse(40000)

	// A new one that stalls is the client having tried again.
	stall(40001)
	if got := s.tick(quic(40001), viaTunnel(9), download(s.n)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Fatalf("a new connection stalling: actions = %+v, want the address confirmed", got)
	}
}

// A server may let a QUIC connection fall silent for reasons of its own, and no
// check of ours can say that it was not a filter. Once is not enough for six
// hours in the tunnel; a filter does it again the next time.
func TestClrJudge_AQUICStallTakesTwoToConfirm(t *testing.T) {
	s := newJudgeSim(t)
	quic := func(op uint64) Flow { return udpFlow(443, op, 100*op, 20, 20000) }
	stall := func() {
		t.Helper()
		op := uint64(20)
		for i := 0; i < 40; i++ {
			op++ // the client goes on asking, and the others are being answered
			if got := s.tick(quic(op), download(s.n)); len(got) > 0 {
				if got[0].Reason != ReasonLateStall || got[0].Tier != TierProbation {
					t.Fatalf("setup: actions = %+v, want a probation for a late stall", got)
				}
				return
			}
		}
		t.Fatal("setup: the stall was never noticed")
	}
	viaTunnel := func(n uint64) Flow { return toward(answeredFlow(n), blockedDst, 41000) }

	stall()
	s.wantNothing(s.tick(viaTunnel(3), download(s.n)), "the first time its TCP answers through the tunnel")
	s.wantTier(blockedDst, TierProbation)
	for end := s.now.Add(s.cfg.TestTTL); s.now.Before(end); {
		s.tick(download(s.n))
	}
	s.wantTier(blockedDst, "")

	// Within the time that the answer is remembered for, the same again.
	stall()
	if got := s.tick(viaTunnel(6), download(s.n)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Fatalf("the second time: actions = %+v, want the address confirmed", got)
	}

	// TCP that stalls the same way, with the same witnesses, needs no second time.
	s = newJudgeSim(t)
	s.accuse(ReasonLateStall, func(i int) []Flow { return []Flow{download(i)} })
	if got := s.tick(viaTunnel(3), download(s.n)); len(got) != 1 || got[0].Tier != TierConfirmed {
		t.Errorf("a TCP stall: actions = %+v, want the address confirmed at once", got)
	}
}

// What was opened through the tunnel on the first probation may go on
// answering long after it -- a download -- and each of those answers is noted
// (stillHelps). The client's next try directly is a new connection all the
// same, though it is older than the tunnel's latest answer by the time it has
// stalled: the second time was never counted for as long as the download ran.
func TestClrJudge_ADownloadThroughTheTunnelDoesNotHideTheSecondStall(t *testing.T) {
	s := newJudgeSim(t)
	op, via := uint64(20), uint64(3)
	quic := func(sport uint) Flow {
		op++ // the client goes on asking
		f := udpFlow(443, op, 100*op, 20, 20000)
		f.SPort = sport
		return f
	}
	viaTunnel := func() Flow {
		via += 3 // and the download goes on
		return toward(answeredFlow(via), blockedDst, 41000)
	}

	for i := 0; ; i++ {
		if got := s.tick(quic(40000), download(s.n)); len(got) > 0 {
			if got[0].Reason != ReasonLateStall || got[0].Tier != TierProbation {
				t.Fatalf("setup: actions = %+v, want a probation for a late stall", got)
			}
			break
		}
		if i == 400 {
			t.Fatal("setup: the first stall was never noticed")
		}
	}
	s.wantNothing(s.tick(viaTunnel(), download(s.n)), "the first time its TCP answers through the tunnel")
	for end := s.now.Add(s.cfg.TestTTL); s.now.Before(end); {
		s.tick(viaTunnel(), download(s.n))
	}
	s.wantTier(blockedDst, "")

	// The client tries QUIC again, directly, with the download still running.
	for i := 0; ; i++ {
		got := s.tick(quic(40001), viaTunnel(), download(s.n))
		if len(got) > 0 {
			got = append(got, s.tick(quic(40001), viaTunnel(), download(s.n))...)
			for _, a := range got {
				if a.Tier == TierConfirmed {
					return
				}
			}
			t.Fatalf("a new connection stalling while the download ran: actions = %+v, want the address confirmed", got)
		}
		if i == 400 {
			t.Fatal("the second stall was never noticed")
		}
	}
}
