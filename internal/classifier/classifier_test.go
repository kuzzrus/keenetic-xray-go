package classifier

import (
	"net"
	"testing"
	"time"
)

const testRedirectPort = 12080

func testConfig() *Config {
	cfg := DefaultConfig()
	_, n, _ := net.ParseCIDR("192.168.1.0/24")
	cfg.LANSubnets = []*net.IPNet{n}
	cfg.RedirectPort = testRedirectPort
	return &cfg
}

const (
	lanSrc     = "192.168.1.5"
	blockedDst = "1.2.3.4"
)

func tcpFlow(state string, op, ob, rp, rb uint64) Flow {
	return Flow{L4Proto: 6, Proto: "tcp", Src: lanSrc, Dst: blockedDst,
		SPort: 40000, DPort: 443, TCPState: state, OP: op, OB: ob, RP: rp, RB: rb, HasReply: rp > 0}
}

func udpFlow(dport uint, op, ob, rp, rb uint64) Flow {
	return Flow{L4Proto: 17, Proto: "udp", Src: lanSrc, Dst: blockedDst,
		SPort: 40000, DPort: dport, OP: op, OB: ob, RP: rp, RB: rb, HasReply: rp > 0}
}

// classifyIntervalForTest mirrors cmd/keenetic-xray's own classifyInterval
// (500ms) -- this package doesn't import that constant (leaf package, no
// dependency on cmd/keenetic-xray), it just needs the realistic gap between
// two looks at conntrack.
const classifyIntervalForTest = 500 * time.Millisecond

// clrFastTwice shows ClrFast the same connections on two ticks in a row, the
// second one at now -- what it takes for silence to count.
func clrFastTwice(t *testing.T, cfg *Config, state *State, flows []Flow, now time.Time) []Action {
	t.Helper()
	if got := ClrFast(cfg, state, flows, now.Add(-classifyIntervalForTest)); len(got) != 0 {
		t.Errorf("first look: actions = %+v, want none", got)
	}
	return ClrFast(cfg, state, flows, now)
}

// clrSoftTwice is the same for ClrSoft.
func clrSoftTwice(t *testing.T, cfg *Config, state *State, flows []Flow, now time.Time) []Action {
	t.Helper()
	if got := ClrSoft(cfg, state, flows, now.Add(-classifyIntervalForTest)); len(got) != 0 {
		t.Errorf("first look: actions = %+v, want none", got)
	}
	return ClrSoft(cfg, state, flows, now)
}

// --- ClrFast ---

func TestClrFast_TCPSyn(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	actions := clrFastTwice(t, cfg, state, []Flow{tcpFlow("SYN_SENT", 2, 120, 0, 0)}, now)
	if len(actions) != 2 || actions[0].Kind != ActionAddIP || actions[0].IP != blockedDst || actions[1].Kind != ActionDeleteConntrack {
		t.Fatalf("actions = %+v, want [AddIP, DeleteConntrack]", actions)
	}
	if !state.Test[0].has(blockedDst, now) {
		t.Error("dst should be in the tcp test state")
	}
}

func TestClrFast_TCPSyn_NotEnoughPackets(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	actions := clrFastTwice(t, cfg, state, []Flow{tcpFlow("SYN_SENT", 1, 60, 0, 0)}, now)
	if len(actions) != 0 {
		t.Errorf("actions = %+v, want none (op below FastSynMinOp)", actions)
	}
}

// A lost SYN is repeated a second later and answered one round trip after
// that. A tick landing inside the round trip sees two SYNs and no reply.
func TestClrFast_TCPSyn_AnsweredBeforeTheSecondLook(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	if got := ClrFast(cfg, state, []Flow{tcpFlow("SYN_SENT", 2, 120, 0, 0)}, now); len(got) != 0 {
		t.Fatalf("first look: actions = %+v, want none", got)
	}
	if got := ClrFast(cfg, state, []Flow{tcpFlow("ESTABLISHED", 4, 700, 3, 3000)}, now.Add(classifyIntervalForTest)); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- it was answered", got)
	}
}

// Two ticks can come almost together when the loop was held up; that is still
// one look.
func TestClrFast_TCPSyn_TwoTicksInARowAreOneLook(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	flows := []Flow{tcpFlow("SYN_SENT", 2, 120, 0, 0)}
	ClrFast(cfg, state, flows, now)
	if got := ClrFast(cfg, state, flows, now.Add(20*time.Millisecond)); len(got) != 0 {
		t.Errorf("20 ms later: actions = %+v, want none", got)
	}
	if got := ClrFast(cfg, state, flows, now.Add(classifyIntervalForTest)); len(got) != 2 {
		t.Errorf("half a second later: actions = %+v, want the promotion", got)
	}
}

// The conntrack entry of an attempt its client gave up on stays for up to two
// minutes, and an address may come up for classification again in the meantime
// -- its probation over, its cooldown over. The dead entry must not put it
// straight back: that is how one short outage used to keep healthy sites in
// the tunnel.
func TestClrFast_AbandonedSYNIsNoEvidence(t *testing.T) {
	cfg, state, t0 := testConfig(), NewState(), time.Now()
	abandoned := []Flow{tcpFlow("SYN_SENT", 4, 240, 0, 0)}
	state.Cooldown[0].add(blockedDst, t0, cfg.CooldownOKTTL)
	now := t0
	for ; now.Sub(t0) < 2*time.Minute; now = now.Add(classifyIntervalForTest) {
		if got := ClrFast(cfg, state, abandoned, now); len(got) != 0 {
			t.Fatalf("%v after the last SYN: actions = %+v, want none", now.Sub(t0), got)
		}
		state.Expire(now)
	}

	// Somebody does ask again: that counts at the usual pace.
	retried := []Flow{tcpFlow("SYN_SENT", 5, 300, 0, 0)}
	if got := clrFastTwice(t, cfg, state, retried, now.Add(classifyIntervalForTest)); len(got) != 2 {
		t.Errorf("a new SYN from the same connection: actions = %+v, want the promotion", got)
	}
}

// A port comes round again: the new connection is not as old as the last one
// that used it.
func TestClrFast_ReusedPortStartsOver(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	ClrFast(cfg, state, []Flow{tcpFlow("TIME_WAIT", 20, 9000, 30, 40000)}, now)
	for i, want := range []int{0, 2} {
		now = now.Add(classifyIntervalForTest)
		if got := ClrFast(cfg, state, []Flow{tcpFlow("SYN_SENT", 2, 120, 0, 0)}, now); len(got) != want {
			t.Errorf("look %d at the new connection: actions = %+v, want %d of them", i+1, got, want)
		}
	}
}

func TestClrFast_TCPClose(t *testing.T) {
	const synAck, ack, rst, hello = 60, 52, 40, 52 + 517
	const w10SynAck, w10Ack, w10Hello = 52, 40, 40 + 517 // no timestamps: Windows
	cases := []struct {
		name string
		flow Flow
		want bool
	}{
		{"reset in answer to the request", tcpFlow("CLOSE", 3, 60+ack+hello, 2, synAck+rst), true},
		{"the same, the request acknowledged first", tcpFlow("CLOSE", 3, 60+ack+hello, 3, synAck+ack+rst), true},
		{"the same from Windows", tcpFlow("CLOSE", 3, 52+w10Ack+w10Hello, 2, w10SynAck+rst), true},
		{"a short plain-HTTP request from Windows", tcpFlow("CLOSE", 3, 52+w10Ack+40+78, 2, w10SynAck+rst), true},

		// The client's own doing: a program that raced several connections
		// drops the losers. Measured 2026-12-27: this alone put healthy sites
		// into the redirect set.
		{"cancelled before the SYN-ACK arrived", tcpFlow("CLOSE", 2, 60+rst, 1, synAck), false},
		{"connected and dropped without asking", tcpFlow("CLOSE", 3, 60+ack+rst, 1, synAck), false},
		{"dropped with the request still on its way", tcpFlow("CLOSE", 4, 60+ack+hello+rst, 1, synAck), false},

		// A server that works and will not have this client: its answer is a TLS
		// alert, seven bytes, and then it hangs up. That is no filter's reset.
		{"refused with a TLS alert, then reset", tcpFlow("CLOSE", 4, 60+2*ack+hello, 4, synAck+ack+ack+7+rst), false},
		{"the same from Windows", tcpFlow("CLOSE", 4, 52+2*w10Ack+w10Hello, 4, w10SynAck+w10Ack+w10Ack+7+rst), false},
		{"the same, the alert with the ACK", tcpFlow("CLOSE", 4, 52+2*w10Ack+w10Hello, 3, w10SynAck+w10Ack+7+rst), false},
		// ... and these are: nothing but headers came back, however many resets.
		{"reset three times over", tcpFlow("CLOSE", 3, 60+ack+hello, 5, synAck+ack+3*rst), true},
		{"the same from Windows", tcpFlow("CLOSE", 3, 52+w10Ack+w10Hello, 5, w10SynAck+w10Ack+3*rst), true},

		{"answered, then reset", tcpFlow("CLOSE", 5, 60+3*ack+hello, 4, synAck+ack+1492+rst), false},
		{"reset after a long upload", tcpFlow("CLOSE", 400, 400*1492, 201, synAck+199*ack+rst), false},
		{"closed the normal way", tcpFlow("TIME_WAIT", 5, 60+3*ack+hello, 3, synAck+2*ack), false},
	}
	for _, c := range cases {
		cfg, state, now := testConfig(), NewState(), time.Now()
		got := ClrFast(cfg, state, []Flow{c.flow}, now)
		if promoted := len(got) == 2; promoted != c.want {
			t.Errorf("%s: actions = %+v, promoted = %v, want %v", c.name, got, promoted, c.want)
		}
	}
}

// Four datagrams out and none back is what every QUIC handshake looks like for
// one round trip, and a tick lands there often enough: on a live router this
// rule listed 4 of 4 healthy QUIC servers (2026-12-27).
func TestClrFast_QUICIsNotItsBusiness(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	for i := 0; i < 20; i++ {
		now = now.Add(classifyIntervalForTest)
		if got := ClrFast(cfg, state, []Flow{udpFlow(443, uint64(4+i), 5000, 0, 0)}, now); len(got) != 0 {
			t.Fatalf("actions = %+v, want none", got)
		}
	}
}

func TestClrFast_SkipsNonLANAndPrivateDst(t *testing.T) {
	cfg, now := testConfig(), time.Now()
	nonLAN := tcpFlow("SYN_SENT", 5, 300, 0, 0)
	nonLAN.Src = "203.0.113.9"
	privateDst := tcpFlow("SYN_SENT", 5, 300, 0, 0)
	privateDst.Dst = "10.1.1.1"

	if got := clrFastTwice(t, cfg, NewState(), []Flow{nonLAN}, now); len(got) != 0 {
		t.Errorf("non-LAN src: actions = %+v, want none", got)
	}
	if got := clrFastTwice(t, cfg, NewState(), []Flow{privateDst}, now); len(got) != 0 {
		t.Errorf("private dst: actions = %+v, want none", got)
	}
}

// How a connection fares inside the tunnel says nothing about the direct path.
func TestDetectors_SkipTunnelledConnections(t *testing.T) {
	cfg, now := testConfig(), time.Now()
	silentSYN, stall := tcpFlow("SYN_SENT", 5, 300, 0, 0), tcpFlow("ESTABLISHED", 6, 3000, 2, 112)
	reset := tcpFlow("CLOSE", 3, 681, 2, 100)

	for _, f := range []Flow{silentSYN, reset} {
		if got := ClrFast(cfg, NewState(), []Flow{f}, now); len(got) == 0 && f.TCPState == "CLOSE" {
			t.Fatalf("setup: %+v should be promoted when it is direct", f)
		}
		if got := clrFastTwice(t, cfg, NewState(), []Flow{tunnelled(f)}, now); len(got) != 0 {
			t.Errorf("ClrFast, %s: actions = %+v, want none", f.TCPState, got)
		}
	}
	if got := clrSoftTwice(t, cfg, NewState(), []Flow{stall}, now); len(got) != 2 {
		t.Fatalf("setup: a direct stall should be promoted, got %+v", got)
	}
	if got := clrSoftTwice(t, cfg, NewState(), []Flow{tunnelled(stall)}, now); len(got) != 0 {
		t.Errorf("ClrSoft: actions = %+v, want none", got)
	}

	state := NewState()
	for i := 0; i < 20; i++ { // late stall: keeps sending, the replies have stopped
		f := tunnelled(tcpFlow("ESTABLISHED", uint64(20+4*i), 9000, 15, 9000))
		if got := ClrSoft(cfg, state, []Flow{f}, now.Add(time.Duration(i)*classifyIntervalForTest)); len(got) != 0 {
			t.Fatalf("late stall: actions = %+v, want none", got)
		}
	}
}

func TestClrFast_SkipsExcludedRangeDst(t *testing.T) {
	cfg, now := testConfig(), time.Now()
	cfg.ExcludedRangeLookup = func(ip string) (string, bool) {
		if ip == blockedDst {
			return "1.2.3.0/24", true
		}
		return "", false
	}
	actions := clrFastTwice(t, cfg, NewState(), []Flow{tcpFlow("SYN_SENT", 5, 300, 0, 0)}, now)
	if len(actions) != 0 {
		t.Errorf("actions = %+v, want none -- dst matches ExcludedRangeLookup", actions)
	}
}

func TestExcludedRangeLookup_NotConsultedWhenNil(t *testing.T) {
	cfg := testConfig()
	if cfg.ExcludedRangeLookup != nil {
		t.Fatal("testConfig()/DefaultConfig() should leave ExcludedRangeLookup nil")
	}
	actions := clrFastTwice(t, cfg, NewState(), []Flow{tcpFlow("SYN_SENT", 5, 300, 0, 0)}, time.Now())
	if len(actions) == 0 {
		t.Fatal("actions = none, want a promotion -- ExcludedRangeLookup unset should never veto")
	}
}

// TestClrFast_SilentSYNOnNonWebPortNeverPromotes is the torrent case,
// confirmed live 2026-09-16: a dead BitTorrent peer looks exactly like
// ClrFast's silent-SYN signature, and a swarm has dozens at a time. The
// same flow shape must still promote on 80/443 -- the point is the port,
// not the signal.
func TestClrFast_SilentSYNOnNonWebPortNeverPromotes(t *testing.T) {
	cfg, now := testConfig(), time.Now()
	for _, dport := range []uint{6881, 51413, 25, 22, 3478} {
		f := tcpFlow("SYN_SENT", 5, 300, 0, 0)
		f.DPort = dport
		if got := clrFastTwice(t, cfg, NewState(), []Flow{f}, now); len(got) != 0 {
			t.Errorf("dport %d: actions = %+v, want none", dport, got)
		}
	}
	for _, dport := range []uint{80, 443} {
		f := tcpFlow("SYN_SENT", 5, 300, 0, 0)
		f.DPort = dport
		if got := clrFastTwice(t, cfg, NewState(), []Flow{f}, now); len(got) == 0 {
			t.Errorf("dport %d: want a promotion, web traffic is the whole point", dport)
		}
	}
}

func TestClrFast_SkipsExistingCandidate(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	state.OK[0].add(blockedDst, now, time.Hour) // already confirmed
	f := tcpFlow("SYN_SENT", 5, 300, 0, 0)
	actions := clrFastTwice(t, cfg, state, []Flow{f}, now)
	// Still direct, it can only have set out before the address was confirmed. That
	// one connection is moved into the tunnel, and that is all.
	if len(actions) != 1 || actions[0].Kind != ActionDeleteConntrack || actions[0].Flow != f {
		t.Errorf("actions = %+v, want nothing but the connection torn down -- already in ok state", actions)
	}
}

// --- ClrSoft ---

func TestClrSoft_TCPStall(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	actions := clrSoftTwice(t, cfg, state, []Flow{tcpFlow("ESTABLISHED", 5, 1000, 2, 112)}, now)
	if len(actions) != 2 || actions[0].Reason != ReasonTCPStall {
		t.Fatalf("actions = %+v, want a promotion on the second look", actions)
	}
}

// A small answer is an answer: a 204 to a connectivity check, a TLS alert.
func TestClrSoft_TCPStall_ShortAnswer(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	if got := clrSoftTwice(t, cfg, state, []Flow{tcpFlow("ESTABLISHED", 6, 1300, 2, 60+52+130)}, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none", got)
	}
}

// A first flight of several packets with the answer still under way looks like
// a stall for one round trip; so does one lost segment.
func TestClrSoft_TCPStall_AnsweredBeforeTheSecondLook(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 5, 3000, 1, 60)}, now)
	if got := ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 7, 3100, 6, 5000)}, now.Add(classifyIntervalForTest)); len(got) != 0 {
		t.Errorf("answered: actions = %+v, want none", got)
	}
	// An ACK is not an answer, but it is a sign of life: count from there.
	state = NewState()
	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 5, 3000, 1, 60)}, now)
	if got := ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 6, 3100, 2, 112)}, now.Add(classifyIntervalForTest)); len(got) != 0 {
		t.Errorf("just acknowledged: actions = %+v, want none yet", got)
	}
	if got := ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 6, 3100, 2, 112)}, now.Add(2*classifyIntervalForTest)); len(got) != 2 {
		t.Errorf("acknowledged and nothing more: actions = %+v, want the promotion", got)
	}
}

// A client that left the network with a request unanswered closes nothing: the
// entry stays ESTABLISHED for as long as conntrack keeps those.
func TestClrSoft_AbandonedStallIsNoEvidence(t *testing.T) {
	cfg, state, t0 := testConfig(), NewState(), time.Now()
	state.Cooldown[0].add(blockedDst, t0, cfg.CooldownTTL)
	for now := t0; now.Sub(t0) < 20*time.Minute; now = now.Add(classifyIntervalForTest) {
		if got := ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 9, 5000, 1, 60)}, now); len(got) != 0 {
			t.Fatalf("%v later: actions = %+v, want none", now.Sub(t0), got)
		}
		state.Expire(now)
	}
}

func TestClrSoft_TCPStall_NotEnoughData(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	actions := clrSoftTwice(t, cfg, state, []Flow{tcpFlow("ESTABLISHED", 5, 999, 1, 60)}, now)
	if len(actions) != 0 {
		t.Errorf("actions = %+v, want none (ob below threshold)", actions)
	}
}

func TestClrSoft_SkipsExcludedRangeDst(t *testing.T) {
	cfg, now := testConfig(), time.Now()
	cfg.ExcludedRangeLookup = func(ip string) (string, bool) {
		if ip == blockedDst {
			return "1.2.3.0/24", true
		}
		return "", false
	}
	actions := clrSoftTwice(t, cfg, NewState(), []Flow{tcpFlow("ESTABLISHED", 5, 1000, 2, 112)}, now)
	if len(actions) != 0 {
		t.Errorf("actions = %+v, want none -- dst matches ExcludedRangeLookup", actions)
	}
}

// lateStallAt shows ClrSoft one connection every half a second, which has been
// answered so far and sends another packet at each of the times given (seconds),
// answered no more. It returns when that got it promoted, 0 for never.
func lateStallAt(t *testing.T, flow func(op uint64) Flow, sends ...float64) time.Duration {
	t.Helper()
	cfg, state, t0 := testConfig(), NewState(), time.Now()
	for d := time.Duration(0); d <= 20*time.Second; d += classifyIntervalForTest {
		op := uint64(20)
		for _, s := range sends {
			if s <= d.Seconds() {
				op++
			}
		}
		got := ClrSoft(cfg, state, []Flow{flow(op)}, t0.Add(d))
		state.Expire(t0.Add(d))
		if len(got) == 0 {
			continue
		}
		udp := flow(op).L4Proto == 17
		if len(got) != 2 || got[0].Reason != ReasonLateStall || !state.Test[protoIndex(udp)].has(blockedDst, t0.Add(d)) {
			t.Fatalf("after %v: actions = %+v, want a probation for a late stall", d, got)
		}
		if state.Watch[protoIndex(udp)].has(blockedDst, t0.Add(d)) {
			t.Error("the watch should be over once the address is promoted")
		}
		return d
	}
	return 0
}

func TestClrSoft_LateStall(t *testing.T) {
	var steady []float64
	for s := 0.3; s < 20; s += 0.4 {
		steady = append(steady, s)
	}
	cases := []struct {
		name  string
		sends []float64
		want  time.Duration
	}{
		{"repeated less and less often", []float64{0.3, 0.6, 1.2, 2.4, 4.8, 9.6}, 5500 * time.Millisecond},
		{"sending on and on", steady, 5 * time.Second},
		{"repeated once, late in the watch", []float64{0.3, 6.2}, 7 * time.Second},
		{"a last ACK, then nothing", []float64{0.3}, 0},
		{"idle, then one packet unanswered", []float64{6.2}, 0},
		{"a last ACK and a window update", []float64{0.3, 0.6}, 0},
	}
	for _, c := range cases {
		for proto, flow := range map[string]func(op uint64) Flow{
			"tcp":  func(op uint64) Flow { return tcpFlow("ESTABLISHED", op, 100*op, 20, 20000) },
			"quic": func(op uint64) Flow { return udpFlow(443, op, 100*op, 20, 20000) },
		} {
			if got := lateStallAt(t, flow, c.sends...); got != c.want {
				t.Errorf("%s, %s: promoted after %v, want %v (0 is never)", proto, c.name, got, c.want)
			}
		}
	}
}

// An idle connection sends its last ACK, and seconds later asks for something
// else. Each time a look comes between the packet and what follows it. That
// used to be two sightings of a stall.
func TestClrSoft_LateStall_CaughtTwiceInMidQuestion(t *testing.T) {
	cfg, state, t0 := testConfig(), NewState(), time.Now()
	for d := time.Duration(0); d <= 20*time.Second; d += classifyIntervalForTest {
		f := tcpFlow("ESTABLISHED", 20, 2000, 20, 20000)
		if d >= 500*time.Millisecond {
			f.OP, f.OB = 21, 2052
		}
		if d >= 5*time.Second {
			f.OP, f.OB = 22, 2600
		}
		if d >= 5500*time.Millisecond {
			f.RP, f.RB = 25, 27000
		}
		if got := ClrSoft(cfg, state, []Flow{f}, t0.Add(d)); len(got) != 0 {
			t.Fatalf("after %v: actions = %+v, want none", d, got)
		}
	}
}

func TestClrSoft_TCPLateStall_RepliesResumingCancelsIt(t *testing.T) {
	cfg, state := testConfig(), NewState()
	t0 := time.Now()
	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 8, 0, 1, 0)}, t0)
	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 12, 0, 1, 0)}, t0.Add(2*time.Second))
	if !state.Watch[0].has(blockedDst, t0.Add(2*time.Second)) {
		t.Fatal("expected watching to have started")
	}
	// Reply side becomes active again (rp increased) -- replSilent is now
	// false, so the watch is neither confirmed nor re-armed by this pass.
	got := ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 16, 0, 5, 0)}, t0.Add(4*time.Second))
	if len(got) != 0 {
		t.Errorf("actions = %+v, want none once replies resumed", got)
	}
	// AR-04: this used to be the entire test -- it only checked that
	// nothing was promoted, not that the watch entry itself was cleared.
	// See TestAR04_ResumedRepliesDontLeaveAStaleWatchForALaterStall for
	// why leaving it stale until its own WatchTTL is a real bug.
	if state.Watch[0].has(blockedDst, t0.Add(4*time.Second)) {
		t.Error("watch entry should have been cleared once replies resumed, not left to expire on its own")
	}
}

// TestAR04_ResumedRepliesDontLeaveAStaleWatchForALaterStall is the full
// regression scenario for AR-04: without clearing the watch entry when
// replies resume, a later and genuinely unrelated stall to the same dst
// -- arriving before the stale entry's own WatchTTL expires -- would be
// mistaken by lateStall for the second half of a two-observation
// confirmation and promoted off a single fresh sample.
func TestAR04_ResumedRepliesDontLeaveAStaleWatchForALaterStall(t *testing.T) {
	cfg, state := testConfig(), NewState()
	t0 := time.Now()

	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 8, 0, 1, 0)}, t0)
	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 12, 0, 1, 0)}, t0.Add(2*time.Second))
	if !state.Watch[0].has(blockedDst, t0.Add(2*time.Second)) {
		t.Fatal("expected watching to have started")
	}

	// Replies resume (rp: 1 -> 5) -- the stall is over.
	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 16, 0, 5, 0)}, t0.Add(4*time.Second))
	if state.Watch[0].has(blockedDst, t0.Add(4*time.Second)) {
		t.Fatal("watch entry should have been cleared once replies resumed")
	}

	// +6s from t0: a new, unrelated stall (rp unchanged from the last
	// sample) starts. Without AR-04, the stale watch entry from +2s
	// (otherwise only cleared at +10s) would still be within
	// WatchRetryBelow(4s) of expiring here, and this single fresh sample
	// would be mistaken for the confirming second observation.
	got := ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 20, 0, 5, 0)}, t0.Add(6*time.Second))
	if len(got) != 0 {
		t.Fatalf("actions = %+v, want none -- this is only the first observation of the new stall", got)
	}
	if state.Test[0].has(blockedDst, t0.Add(6*time.Second)) {
		t.Error("dst must not be promoted off a single fresh sample")
	}
	if !state.Watch[0].has(blockedDst, t0.Add(6*time.Second)) {
		t.Error("the new stall should have started its own fresh watch")
	}
}

// TestClrSoft_SilentNonQUICUDPNeverPromotes pins the 2026-09-16 policy
// change: upstream promoted silent UDP on any port outside
// 443/53/67/68/123, which in practice meant BitTorrent DHT and uTP. Only
// QUIC (443) is eligible now -- see promotableDst.
func TestClrSoft_SilentNonQUICUDPNeverPromotes(t *testing.T) {
	cfg, now := testConfig(), time.Now()
	for _, dport := range []uint{80, 53, 67, 68, 123, 6881, 51413} {
		state := NewState()
		got := ClrSoft(cfg, state, []Flow{udpFlow(dport, 100, 0, 0, 0)}, now)
		if len(got) != 0 {
			t.Errorf("dport %d: actions = %+v, want none", dport, got)
		}
	}
}

func TestDirectWatch_ForgetsConnectionsThatAreGone(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	ClrSoft(cfg, state, []Flow{tcpFlow("ESTABLISHED", 8, 0, 1, 0)}, now)
	if len(state.direct.flows) != 1 {
		t.Fatalf("setup: flows = %v, want the connection", state.direct.flows)
	}
	ClrSoft(cfg, state, nil, now.Add(classifyIntervalForTest))
	if len(state.direct.flows) != 0 {
		t.Errorf("flows = %v, want nothing left", state.direct.flows)
	}
}

// --- ClrBlockPromote ---

func addOK(state *State, i int, now time.Time, ttl time.Duration, addrs ...string) {
	for _, a := range addrs {
		state.OK[i].add(a, now, ttl)
	}
}

func TestClrBlockPromote_ThresholdMet(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 {
		t.Fatalf("actions = %+v, want exactly one block promotion", actions)
	}
	a := actions[0]
	if a.Kind != ActionAddIP || a.IP != "1.2.3.0/24" || a.TTL != cfg.BlockTTL {
		t.Errorf("action = %+v, want AddIP 1.2.3.0/24 ttl=%v", a, cfg.BlockTTL)
	}
	if !state.Blocks[0].has("1.2.3.0/24", now) {
		t.Error("promoted block should be recorded in state.Blocks")
	}
}

func TestClrBlockPromote_ThresholdNotMet(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3") // one short of the default threshold (4)

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none below BlockThreshold", got)
	}
}

func TestClrBlockPromote_AlreadyPromotedNotReEmitted(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	state.Blocks[0].add("1.2.3.0/24", now, cfg.BlockTTL) // already promoted this pass

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- block already current, no repeat Action/log line", got)
	}
}

func TestClrBlockPromote_ReJustifiedAfterExpiry(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	state.Blocks[0]["1.2.3.0/24"] = now.Add(-time.Second) // expired as of now (ttlSet.add(...,ttl<=0) means never-expires, not this)

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.2.3.0/24" {
		t.Fatalf("actions = %+v, want the block re-promoted since its own entry has expired", actions)
	}
}

func TestClrBlockPromote_TestTierAloneDoesNotCount(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	for _, a := range []string{"1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4"} {
		state.Test[0].add(a, now, cfg.TestTTL) // provisional only, never confirmed
	}

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- block promotion must only count confirmed (OK) addresses", got)
	}
}

func TestClrBlockPromote_IgnoresExpiredOKEntries(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3")
	state.OK[0]["1.2.3.4"] = now.Add(-time.Second) // stale map entry, already expired (ttlSet.add(...,ttl<=0) means never-expires, not this)

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- the 4th address is expired and shouldn't count", got)
	}
}

func TestClrBlockPromote_DisabledWhenThresholdZero(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.BlockThreshold = 0
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4", "1.2.3.5")

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- BlockThreshold<=0 disables the pass", got)
	}
}

func TestClrBlockPromote_TCPAndUDPTrackedSeparately(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2") // tcp: 2
	addOK(state, 1, now, cfg.OKTTL, "1.2.3.3", "1.2.3.4") // udp: 2 -- 4 total, but split, neither alone meets threshold=4

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- tcp and udp OK entries don't combine toward one block's threshold", got)
	}
}

func TestClrBlockPromote_KnownRangeLookupWidensPromotedBlock(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	cfg.KnownRangeLookup = func(ip string) (string, bool) {
		if ip == "1.2.3.4" { // one of the sample addrs -- exact address doesn't matter, any in the group works
			return "1.2.0.0/20", true
		}
		return "1.2.0.0/20", true
	}

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 {
		t.Fatalf("actions = %+v, want exactly one block promotion", actions)
	}
	if a := actions[0]; a.IP != "1.2.0.0/20" {
		t.Errorf("action IP = %q, want the known range 1.2.0.0/20, not the naive /24", a.IP)
	}
	if state.Blocks[0].has("1.2.3.0/24", now) {
		t.Error("naive /24 should not be recorded in state.Blocks once a known range matched")
	}
	if !state.Blocks[0].has("1.2.0.0/20", now) {
		t.Error("the known range should be recorded in state.Blocks")
	}
}

// A known range may end in the middle of the naive block. Which of the confirmed
// addresses the lookup is given must not depend on the order a map hands them out
// in, or the same evidence widens to one network today and another tomorrow.
func TestClrBlockPromote_AsksAboutTheSameAddressEveryTime(t *testing.T) {
	for i := 0; i < 50; i++ {
		cfg, state, now := testConfig(), NewState(), time.Now()
		addOK(state, 0, now, cfg.OKTTL, "1.2.3.130", "1.2.3.129", "1.2.3.2", "1.2.3.1")
		cfg.KnownRangeLookup = func(ip string) (string, bool) {
			if ip == "1.2.3.1" || ip == "1.2.3.2" {
				return "1.2.3.0/25", true
			}
			return "1.2.3.128/25", true
		}
		if got := ClrBlockPromote(cfg, state, now); len(got) != 1 || got[0].IP != "1.2.3.0/25" {
			t.Fatalf("run %d: actions = %+v, want the range of the first address, 1.2.3.0/25", i, got)
		}
	}
}

func TestClrBlockPromote_KnownRangeLookupNoMatchFallsBackToNaiveBlock(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	cfg.KnownRangeLookup = func(ip string) (string, bool) { return "", false }

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.2.3.0/24" {
		t.Fatalf("actions = %+v, want the naive /24 -- lookup found no known range", actions)
	}
}

func TestClrBlockPromote_KnownRangeLookupNotConsultedWhenNil(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	if cfg.KnownRangeLookup != nil {
		t.Fatal("testConfig()/DefaultConfig() should leave KnownRangeLookup nil")
	}
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.2.3.0/24" {
		t.Fatalf("actions = %+v, want the naive /24 -- nil lookup means the original behavior", actions)
	}
}

func TestClrBlockPromote_TwoNaiveBlocksConvergeOnSameKnownRange(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	addOK(state, 0, now, cfg.OKTTL, "1.2.4.1", "1.2.4.2", "1.2.4.3", "1.2.4.4")
	cfg.KnownRangeLookup = func(ip string) (string, bool) { return "1.2.0.0/20", true }

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 {
		t.Fatalf("actions = %+v, want exactly one promotion -- both naive blocks resolve to the same known range", actions)
	}
	if actions[0].IP != "1.2.0.0/20" {
		t.Errorf("action IP = %q, want 1.2.0.0/20", actions[0].IP)
	}
}

func TestClrBlockPromote_KnownRangeTooWideIsRejected(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	cfg.KnownRangeLookup = func(ip string) (string, bool) { return "1.0.0.0/15", true } // way wider than KnownRangeMinPrefixBits

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.2.3.0/24" {
		t.Fatalf("actions = %+v, want the naive /24 -- known match is too wide, treated as no match", actions)
	}
	if state.Blocks[0].has("1.0.0.0/15", now) {
		t.Error("the too-wide known range should never be recorded")
	}
}

func TestClrBlockPromote_KnownRangeExactlyAtMinPrefixBitsIsAccepted(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.KnownRangeMinPrefixBits = 18
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	cfg.KnownRangeLookup = func(ip string) (string, bool) { return "1.2.0.0/18", true } // exactly at the floor

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.2.0.0/18" {
		t.Fatalf("actions = %+v, want the known /18 -- exactly at the floor, should be accepted", actions)
	}
}

func TestClrBlockPromote_KnownRangeMinPrefixBitsZeroDisablesCap(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.KnownRangeMinPrefixBits = 0
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")
	cfg.KnownRangeLookup = func(ip string) (string, bool) { return "1.0.0.0/8", true } // absurdly wide, cap disabled so still accepted

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.0.0.0/8" {
		t.Fatalf("actions = %+v, want the known /8 -- cap disabled (MinPrefixBits<=0)", actions)
	}
}

func TestKnownRangeAcceptable(t *testing.T) {
	cases := []struct {
		cidr    string
		minBits int
		want    bool
	}{
		{"1.2.0.0/20", 18, true},
		{"1.2.0.0/18", 18, true},  // exactly at the floor
		{"1.2.0.0/17", 18, false}, // one bit too wide
		{"1.0.0.0/8", 18, false},
		{"1.0.0.0/8", 0, true},    // cap disabled
		{"not-a-cidr", 18, false}, // defensive: unparseable input is rejected, not accepted
	}
	for _, c := range cases {
		if got := knownRangeAcceptable(c.cidr, c.minBits); got != c.want {
			t.Errorf("knownRangeAcceptable(%q, %d) = %v, want %v", c.cidr, c.minBits, got, c.want)
		}
	}
}

func TestContainingBlock(t *testing.T) {
	if b, ok := containingBlock("31.13.72.5", 24); !ok || b != "31.13.72.0/24" {
		t.Errorf("containingBlock(...,24) = %q,%v, want 31.13.72.0/24,true", b, ok)
	}
	if b, ok := containingBlock("31.13.72.5", 16); !ok || b != "31.13.0.0/16" {
		t.Errorf("containingBlock(...,16) = %q,%v, want 31.13.0.0/16,true", b, ok)
	}
	if _, ok := containingBlock("not-an-ip", 24); ok {
		t.Error("containingBlock on garbage input should report ok=false")
	}
	if _, ok := containingBlock("2001:db8::1", 24); ok {
		t.Error("containingBlock on an IPv6 address should report ok=false")
	}
}

// --- ClrBlockPromote: the block-level Russian exclusion (ExcludedRangeOverlap) ---

// excludeCIDRs builds an ExcludedRangeOverlap that flags a block when it
// intersects any of the given networks -- the same both-ways containment
// test georanges.Table.Overlaps performs, kept local so this package
// stays free of a dependency on that one.
func excludeCIDRs(cidrs ...string) func(string) bool {
	var nets []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	return func(cidr string) bool {
		_, want, err := net.ParseCIDR(cidr)
		if err != nil {
			return false
		}
		for _, n := range nets {
			if n.Contains(want.IP) || want.Contains(n.IP) {
				return true
			}
		}
		return false
	}
}

// TestClrBlockPromote_ExcludedBlockNotPromoted is the defect this field
// closes. Four confirmed addresses in a /24 would ordinarily widen the
// whole /24 into the tunnel as one ipset entry, and the REDIRECT rule
// then matches every address inside it -- including the Russian one the
// per-flow veto had correctly refused to classify all along.
func TestClrBlockPromote_ExcludedBlockNotPromoted(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.ExcludedRangeOverlap = excludeCIDRs("1.2.3.0/28")
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.100", "1.2.3.101", "1.2.3.102", "1.2.3.103")

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- the /24 straddles excluded space", got)
	}
	if state.Blocks[0].has("1.2.3.0/24", now) {
		t.Error("a refused block must not be recorded in state.Blocks either")
	}
}

// TestClrBlockPromote_ExcludedKnownRangeNarrowsToTheNaiveBlock: a
// KnownRangeLookup match is far wider than the naive /24 and much more
// likely to straddle a boundary. When it does, the fix is to fall back
// to the narrow block rather than abandon the promotion -- the widening
// is an optimization, and the naive block here is clean.
func TestClrBlockPromote_ExcludedKnownRangeNarrowsToTheNaiveBlock(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.KnownRangeLookup = func(string) (string, bool) { return "1.2.0.0/18", true }
	cfg.ExcludedRangeOverlap = excludeCIDRs("1.2.60.0/24") // inside the /18, outside the /24
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 {
		t.Fatalf("actions = %+v, want exactly one promotion", actions)
	}
	if actions[0].IP != "1.2.3.0/24" {
		t.Errorf("promoted %q, want the naive 1.2.3.0/24 -- the known range straddles excluded space", actions[0].IP)
	}
}

// TestClrBlockPromote_CleanKnownRangeStillWidens: the exclusion must not
// cost anything when nothing Russian is anywhere near, or it would
// quietly disable the known-range widening this project deliberately
// kept.
func TestClrBlockPromote_CleanKnownRangeStillWidens(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.KnownRangeLookup = func(string) (string, bool) { return "1.2.0.0/18", true }
	cfg.ExcludedRangeOverlap = excludeCIDRs("77.88.0.0/24") // nowhere near
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.2.0.0/18" {
		t.Fatalf("actions = %+v, want the known range 1.2.0.0/18 promoted unchanged", actions)
	}
}

// TestClrBlockPromote_BothTaintedGivesUpEntirely: when even the naive
// block overlaps excluded space there is nothing safe left to widen to.
// The confirmed addresses keep the individual promotions they already
// earned; only the widening is lost.
func TestClrBlockPromote_BothTaintedGivesUpEntirely(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.KnownRangeLookup = func(string) (string, bool) { return "1.2.0.0/18", true }
	cfg.ExcludedRangeOverlap = excludeCIDRs("1.2.3.128/25") // inside both
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")

	if got := ClrBlockPromote(cfg, state, now); len(got) != 0 {
		t.Errorf("actions = %+v, want none -- neither the known range nor the naive block is clean", got)
	}
}

// TestClrBlockPromote_NilOverlapKeepsOldBehavior guards the zero value:
// every pre-existing caller and test leaves this field nil and must see
// exactly what it always saw.
func TestClrBlockPromote_NilOverlapKeepsOldBehavior(t *testing.T) {
	cfg, state, now := testConfig(), NewState(), time.Now()
	cfg.ExcludedRangeOverlap = nil
	addOK(state, 0, now, cfg.OKTTL, "1.2.3.1", "1.2.3.2", "1.2.3.3", "1.2.3.4")

	actions := ClrBlockPromote(cfg, state, now)
	if len(actions) != 1 || actions[0].IP != "1.2.3.0/24" {
		t.Fatalf("actions = %+v, want the unchanged 1.2.3.0/24 promotion", actions)
	}
}
