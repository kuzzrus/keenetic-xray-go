package classifier

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/directpath"
)

const (
	site1   = "www.example.com"
	newAddr = "198.51.100.44"
)

func newNamesSim(t *testing.T) *checkSim {
	s := newCheckSim(t)
	s.cfg.RememberNames = true
	return s
}

// known makes name a known one, as of now.
func (s *checkSim) known(names ...string) {
	for _, n := range names {
		s.state.learn(s.cfg, n, s.now)
	}
}

func (s *checkSim) knownNames() (names []string) {
	for _, k := range s.state.KnownNames(s.cfg, s.now) {
		names = append(names, k.Name)
	}
	return names
}

// told is a client being told where name is.
func (s *checkSim) told(name string, addrs ...string) []Action {
	return ClrNamed(s.cfg, s.state, Heard{Name: name, Addrs: addrs, Flow: Flow{Src: lanSrc}}, s.now)
}

// kinds puts actions into a few words each.
func kinds(actions []Action) string {
	var words []string
	for _, a := range actions {
		switch a.Kind {
		case ActionAddIP:
			words = append(words, fmt.Sprintf("+%s %s/%s", a.IP, a.Tier, a.Reason))
		case ActionRemoveIP:
			words = append(words, fmt.Sprintf("-%s %s", a.IP, a.Reason))
		case ActionDeleteConntrack:
			words = append(words, fmt.Sprintf("x%s:%d", a.Flow.Dst, a.Flow.SPort))
		case ActionDeleteConntrackDst:
			words = append(words, "x"+a.IP)
		case ActionRemember:
			words = append(words, "remember "+a.Name)
		case ActionForget:
			words = append(words, "forget "+a.Name+" "+a.Reason)
		default:
			words = append(words, fmt.Sprintf("%+v", a))
		}
	}
	return strings.Join(words, ", ")
}

func wantKinds(t *testing.T, when string, got []Action, want string) {
	t.Helper()
	if k := kinds(got); k != want {
		t.Errorf("%s: %q, want %q", when, k, want)
	}
}

func TestNames_RememberedWhenTheTunnelHasHelped(t *testing.T) {
	added := "+" + blockedDst + " confirmed/judged-good"
	for _, c := range []struct {
		name, reason string
		change       func(s *checkSim)
		verdict      directpath.Verdict
		want         string
	}{
		{"blocked by its name", ReasonTCPStall, nil, directpath.NoAnswer, added + ", remember " + site1},
		{"the SYN goes nowhere", ReasonFirstSYN, nil, directpath.Frozen, added + ", remember " + site1},
		{"the check cannot tell", ReasonTCPStall, nil, directpath.Unknown, added + ", remember " + site1},
		{"nobody knows the name", ReasonTCPStall, func(s *checkSim) { delete(s.names, 40000) }, directpath.Frozen, added},
		{"it may be another", ReasonTCPStall, func(s *checkSim) {
			s.cfg.NameOf = func(Flow) (string, NameSource) { return site1, NameGuess }
		}, directpath.Frozen, added},
		{"switched off", ReasonTCPStall, func(s *checkSim) { s.cfg.RememberNames = false }, directpath.NoAnswer, added},
	} {
		s := newNamesSim(t)
		s.names[40000] = site1
		if c.change != nil {
			c.change(s)
		}
		a := s.accuse(c.reason)
		s.wantNothing(s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30)), "the check has not come back yet")
		wantKinds(t, c.name, ClrChecked(s.cfg, s.state, CheckResult{Asked: a, Got: directpath.Result{Verdict: c.verdict, Name: a.Name}}, s.now), c.want)
		if got, want := len(s.knownNames()), strings.Count(c.want, "remember"); got != want {
			t.Errorf("%s: %d known names, want %d", c.name, got, want)
		}
	}
}

// A connection that some other route has taken says nothing about the direct path.
func TestNames_NotOfConnectionsThatWentAnotherWay(t *testing.T) {
	for wan, want := range map[string]int{wanAddr: 1, "203.0.113.99": 0, "": 0} {
		s := newNamesSim(t)
		s.cfg.MaxChecks, s.cfg.WANAddr = 0, wan
		s.names[40000] = site1
		s.accuse(ReasonTCPStall)
		if got := s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30)); len(got) != 1+want || got[0].Tier != TierConfirmed {
			t.Errorf("our own address is %q: %s", wan, kinds(got))
		}
		if got := s.knownNames(); len(got) != want {
			t.Errorf("our own address is %q: %v remembered, want %d", wan, got, want)
		}
	}
}

func TestClrNamed(t *testing.T) {
	s := newNamesSim(t)
	s.wantNothing(s.told(site1, newAddr), "nothing is known about it")
	s.known(site1)
	s.wantNothing(s.told("example.com", newAddr), "that is another site")

	s.cfg.UserExcluded = func(ip string) bool { return ip == "198.51.100.3" }
	s.cfg.ExcludedRangeLookup = func(ip string) (string, bool) { return "", ip == "198.51.100.4" }
	s.state.Cooldown[0].add("198.51.100.5", s.now, time.Minute)
	s.state.OK[0].add("198.51.100.6", s.now, time.Minute)
	got := s.told(site1, "198.51.100.1", "192.168.1.7", "0.0.0.0", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.2")
	wantKinds(t, "all sorts of addresses", got, "+198.51.100.1 named/known-name, +198.51.100.2 named/known-name")
	if a := got[0]; a.TTL != s.cfg.ProvenTTL || a.Name != site1 || a.Flow.Src != lanSrc {
		t.Errorf("%+v, want it to say for how long, what for and for whom", a)
	}

	s.idle(s.cfg.ProvenTTL / 3)
	s.wantNothing(s.told(site1, "198.51.100.1"), "it has just been added")
	s.idle(s.cfg.ProvenTTL / 3)
	wantKinds(t, "asked for again later", s.told(site1, "198.51.100.1"), "+198.51.100.1 named/known-name")

	var many []string
	for i := 0; i < 100; i++ {
		many = append(many, fmt.Sprintf("203.0.113.%d", 100+i))
	}
	if got := s.told(site1, many...); len(got) != maxNamed {
		t.Errorf("%d addresses of one answer, want %d", len(got), maxNamed)
	}

	s.cfg.RememberNames = false
	s.wantNothing(s.told(site1, newAddr), "switched off")
}

// What a client has just been told holds for the connection that it makes next,
// and not for the ones that it already has.
func TestNames_ToldBeforeTheConnection(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, later NameSource
		want          string
		sure          bool
	}{
		{"told right before", NameTold, NameGuess, site1, true},
		{"told something else later", NameGuess, NameTold, "other.example", false},
		{"it asks for something else in the end", NameTold, NameAsked, "other.example", true},
	} {
		s := newNamesSim(t)
		name, from := site1, c.before
		s.cfg.NameOf = func(Flow) (string, NameSource) { return name, from }
		s.tick(leaving(firstSYN(blockedDst, 40000)))
		name, from = "other.example", c.later
		var got []Action
		for i := 0; i < 20 && len(got) == 0; i++ {
			got = s.tick(leaving(accused[ReasonTCPStall](i)), elsewhere(i))
		}
		if len(got) == 0 || got[0].Tier != TierProbation || len(s.asked) != 1 {
			t.Fatalf("%s: setup: %s, asked %+v", c.name, kinds(got), s.asked)
		}
		if a := s.asked[0]; a.Name != c.want || a.NameSure != c.sure {
			t.Errorf("%s: checked under %q, %v, want %q, %v", c.name, a.Name, a.NameSure, c.want, c.sure)
		}
	}
}

// Most of the addresses are never used. That is no failure of theirs.
func TestClrNamed_NobodyConnects(t *testing.T) {
	s := newNamesSim(t)
	s.known(site1)
	s.told(site1, newAddr)
	for end := s.now.Add(s.cfg.ProvenTTL); s.now.Before(end); {
		s.wantNothing(s.tick(), "nobody has connected")
		if len(s.asked) != 0 {
			t.Fatalf("asked %+v", s.asked)
		}
	}
	if len(s.lapsed) != 1 || s.lapsed[0].Addr != newAddr || s.lapsed[0].Tier != TierNamed {
		t.Errorf("lapsed: %+v, want the address, with nothing to say about it", s.lapsed)
	}
	s.wantTier(newAddr, "")
}

// use has a client connect to newAddr, an address of site1's, and get into the
// tunnel. It returns the check that follows.
func (s *checkSim) use(sport, dport uint) Action {
	s.t.Helper()
	f := toward(waitingFlow(), newAddr, sport)
	f.DPort = dport
	s.wantNothing(s.tick(f), "it may be answered yet")
	wantKinds(s.t, "in use", s.tick(f), "+"+newAddr+" probation/known-name")
	if len(s.asked) != 1 || s.asked[0].IP != newAddr || s.asked[0].Name != site1 || !s.asked[0].NameSure || s.asked[0].Flow.DPort != 443 {
		s.t.Fatalf("asked %+v, want a check of %s under %s, on port 443", s.asked, newAddr, site1)
	}
	return s.asked[0]
}

func TestClrNamed_CheckedWhenInUse(t *testing.T) {
	answered := func(n uint64) Flow { return toward(answeredFlow(n), newAddr, 42000) }

	// Still blocked: the name is as good as new, and the address one like any other.
	s := newNamesSim(t)
	s.known(site1)
	first := s.now
	s.told(site1, newAddr)
	s.idle(time.Minute)
	a := s.use(42000, 80)
	s.wantNothing(s.tick(answered(2)), "the check comes first")
	wantKinds(t, "blocked", s.answer(a, directpath.NoAnswer, site1, true), "+"+newAddr+" confirmed/judged-good")
	if list := s.state.KnownNames(s.cfg, s.now); len(list) != 1 || !list[0].Proven.After(first) {
		t.Errorf("%+v, want the time of the check", list)
	}

	// The check cannot tell: that the tunnel answers has to do, and says nothing
	// about the name.
	s = newNamesSim(t)
	s.known(site1)
	first = s.now
	s.told(site1, newAddr)
	a = s.use(42000, 443)
	s.wantNothing(s.answer(a, directpath.Unknown, site1, true), "nothing new")
	wantKinds(t, "unclear", s.tick(answered(2)), "+"+newAddr+" confirmed/judged-good")
	if list := s.state.KnownNames(s.cfg, s.now); len(list) != 1 || !list[0].Proven.Equal(first) {
		t.Errorf("%+v, want it proven at %v and never again", list, first)
	}

	// It works, so it is given back, and not taken again for a while.
	s = newNamesSim(t)
	s.known(site1)
	s.told(site1, newAddr)
	a = s.use(42000, 443)
	wantKinds(t, "works", s.answer(a, directpath.Works, site1, true), "-"+newAddr+" works-directly")
	s.wantNothing(s.told(site1, newAddr), "it works directly")
	wantKinds(t, "another address", s.told(site1, "198.51.100.45"), "+198.51.100.45 named/known-name")
	s.now = s.now.Add(pauseWorks[0])
	wantKinds(t, "an hour later", s.told(site1, newAddr), "+"+newAddr+" named/known-name")

	// The third time in a row is the last.
	a = s.use(42001, 443)
	wantKinds(t, "works again", s.answer(a, directpath.Works, site1, true), "-"+newAddr+" works-directly")
	s.now = s.now.Add(pauseWorks[1])
	s.told(site1, newAddr)
	if s.tick(); len(s.asked) != 0 {
		t.Errorf("asked %+v about an address that nobody uses, for having been checked before", s.asked)
	}
	a = s.use(42002, 443)
	wantKinds(t, "works for the third time", s.answer(a, directpath.Works, site1, true), "forget "+site1+" works-directly, -"+newAddr+" works-directly")
	s.now = s.now.Add(pauseWorks[2])
	s.wantNothing(s.told(site1, newAddr), "forgotten")
}

func TestClrNamed_ABlockInBetweenCounts(t *testing.T) {
	s := newNamesSim(t)
	s.known(site1)
	for i := 0; i < 2*maxFine; i++ {
		if i%maxFine == maxFine-1 {
			s.state.learn(s.cfg, site1, s.now)
			continue
		}
		s.wantNothing(s.state.fine(site1), "not three times in a row")
	}
}

// Without the checks an answer is all there is. So once in a while the site has to
// prove anew that it needs the tunnel.
func TestClrNamed_WithoutChecks(t *testing.T) {
	s := newNamesSim(t)
	s.cfg.MaxChecks = 0
	s.known(site1)
	s.told(site1, newAddr)
	s.tick(toward(waitingFlow(), newAddr, 42000))
	wantKinds(t, "answered", s.tick(toward(answeredFlow(2), newAddr, 42000)),
		"+"+newAddr+" probation/known-name, +"+newAddr+" confirmed/judged-good")
	s.now = s.now.Add(maxOKLifetime(s.cfg) - time.Minute)
	if got := s.knownNames(); len(got) != 1 {
		t.Errorf("forgotten too early: %v", got)
	}
	s.now = s.now.Add(time.Minute)
	s.wantNothing(s.told(site1, "198.51.100.45"), "too old to count")
	if got := s.knownNames(); len(got) != 0 {
		t.Errorf("not forgotten: %v", got)
	}

	s = newNamesSim(t)
	s.known(site1)
	s.now = s.now.Add(nameLife - time.Minute)
	if got := s.knownNames(); len(got) != 1 {
		t.Errorf("forgotten too early with the checks on: %v", got)
	}
	s.now = s.now.Add(time.Minute)
	if got := s.knownNames(); len(got) != 0 {
		t.Errorf("not forgotten with the checks on: %v", got)
	}
}

// The clients have trouble with an address that every check finds in order. To
// bring its site into the tunnel by name would be to have a check bring it back
// out again, for ever.
func TestNames_NotOfSitesThatChecksFindWorking(t *testing.T) {
	s := newNamesSim(t)
	s.names[40000] = site1
	a := s.accuse(ReasonTCPStall)
	wantKinds(t, "works", s.answer(a, directpath.Works, site1, true), "-"+blockedDst+" works-directly")
	s.idle(time.Minute)
	a = s.accuse(ReasonTCPStall)
	s.wantNothing(s.answer(a, directpath.Works, site1, true), "cleared once already")
	wantKinds(t, "the tunnel helps", s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30)), "+"+blockedDst+" confirmed/judged-good")
	if got := s.knownNames(); len(got) != 0 {
		t.Errorf("remembered %v", got)
	}
}

// A confirmed address is checked from time to time, and that tells something about
// its site, too.
func TestNames_ConfirmedAddresses(t *testing.T) {
	s := newNamesSim(t)
	a := s.accuse(ReasonTCPStall)
	s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30))
	wantKinds(t, "confirmed without a name", s.answer(a, directpath.Frozen, "", false), "+"+blockedDst+" confirmed/judged-good")
	s.names[40000] = site1
	s.now = s.now.Add(s.cfg.OKTTL)
	s.state.OK[0].add(blockedDst, s.now, s.cfg.OKTTL)
	s.tick(toward(answeredFlow(4), blockedDst, 41000))
	if len(s.asked) != 1 || s.asked[0].Name != site1 {
		t.Fatalf("setup: asked %+v", s.asked)
	}
	wantKinds(t, "still blocked, and by now the name is known", s.answer(s.asked[0], directpath.NoAnswer, site1, true), "remember "+site1)
}

// --- stragglers ---

func TestStragglers(t *testing.T) {
	hello := leaving(tcpFlow("ESTABLISHED", 3, 60+52+569, 1, 60))
	fine := leaving(tcpFlow("ESTABLISHED", 40, 4000, 40, 50000))
	for name, c := range map[string]struct {
		f    Flow
		want bool
	}{
		"a SYN on its way":          {firstSYN(newAddr, 43000), true},
		"a hello without an answer": {hello, true},
		"a download that froze":     {frozenDownload(19), true},
		"one that is all right":     {fine, false},
		"one in the tunnel":         {tunnelled(hello), false},
		"QUIC":                      {leaving(udpFlow(443, 5, 6000, 0, 0)), false},
	} {
		s := newNamesSim(t)
		s.known(site1)
		f := toward(c.f, newAddr, 43000)
		early := f
		early.OP, early.OB, early.RP, early.RB = 1, 60, 0, 0
		s.tick(early)
		s.told(site1, newAddr) // too late
		var got []Action
		for i := 0; i < 8; i++ {
			for _, a := range s.tick(f) {
				if a.Kind == ActionDeleteConntrack {
					got = append(got, a)
				}
			}
		}
		if want := map[bool]string{true: "x" + newAddr + ":43000"}[c.want]; kinds(got) != want {
			t.Errorf("%s: %q, want %q", name, kinds(got), want)
		}
	}
}

// The client asks for the site's name itself, on a connection that has gone out
// directly: its DNS server is one that nobody here can listen to.
func TestClrNamed_TheConnectionIsOnItsWay(t *testing.T) {
	s := newNamesSim(t)
	s.known(site1)
	f := leaving(toward(tcpFlow("ESTABLISHED", 3, 60+52+569, 1, 60), newAddr, 43000))
	s.tick(f)
	heard := Heard{Name: site1, Addrs: []string{newAddr}, Flow: Flow{L4Proto: 6, Proto: "tcp", Src: f.Src, Dst: newAddr, SPort: 43000, DPort: 443}}
	wantKinds(t, "first seen", ClrNamed(s.cfg, s.state, heard, s.now), "+"+newAddr+" named/known-name, x"+newAddr+":43000")
	s.wantNothing(s.tick(f), "torn down already")
	heard.Flow.SPort = 43001
	wantKinds(t, "one more", ClrNamed(s.cfg, s.state, heard, s.now), "x"+newAddr+":43001")

	s.answer(s.use(42000, 443), directpath.Works, site1, true)
	s.wantNothing(ClrNamed(s.cfg, s.state, heard, s.now), "this address works, so the connection does")
}

// The capture sees the connections of the guest network as well, and the DNS
// answers given there, but the redirect is for the LAN interface. What a device
// from there asks for or connects to changes nothing: not its own connection,
// which would go the same way again, and not the set that the home network's
// connections are matched against.
func TestClrNamed_ADeviceThatTheRedirectDoesNotServe(t *testing.T) {
	s := newNamesSim(t)
	s.known(site1)
	const guest = "10.1.30.7"
	if fromLAN(s.cfg, guest) {
		t.Fatalf("setup: %s is in the LAN of this test", guest)
	}
	connects := Heard{Name: site1, Addrs: []string{newAddr}, Flow: Flow{L4Proto: 6, Proto: "tcp", Src: guest, Dst: newAddr, SPort: 43000, DPort: 443}}
	s.wantNothing(ClrNamed(s.cfg, s.state, connects, s.now), "a connection from the guest network")
	asks := Heard{Name: site1, Addrs: []string{newAddr}, Flow: Flow{Src: guest}}
	s.wantNothing(ClrNamed(s.cfg, s.state, asks, s.now), "a DNS answer given to the guest network")
	if _, tier := s.state.tierOf(newAddr, s.now); tier != "" {
		t.Fatalf("the address is in the redirect set (%s) for what a guest did", tier)
	}

	// An answer that nobody knows the asker of (over IPv6) counts, as before.
	unknown := Heard{Name: site1, Addrs: []string{newAddr}}
	wantKinds(t, "asked by nobody knows who", ClrNamed(s.cfg, s.state, unknown, s.now), "+"+newAddr+" named/known-name")
}

// --- the operator's list ---

func TestExcludedNames(t *testing.T) {
	excluded := func(cfg *Config) {
		cfg.UserExcludedName = func(name string) bool { return name == site1 }
	}

	// What is in the tunnel by now, under any of the three.
	s := newNamesSim(t)
	s.known(site1, "example.org")
	s.told(site1, newAddr)
	s.told("example.org", "203.0.113.200")
	s.names[40000] = site1
	a := s.accuse(ReasonTCPStall)
	s.tick(toward(answeredFlow(3), blockedDst, 41000), elsewhere(30))
	s.answer(a, directpath.NoAnswer, site1, true)
	s.wantTier(blockedDst, TierConfirmed)
	excluded(s.cfg)
	got := ClrPurgeExcluded(s.cfg, s.state, s.now)
	for _, want := range []string{"forget " + site1 + " excluded", "-" + newAddr + " excluded", "x" + newAddr, "-" + blockedDst + " excluded", "x" + blockedDst} {
		if !strings.Contains(kinds(got), want) {
			t.Errorf("%q does not have %q", kinds(got), want)
		}
	}
	if len(got) != 5 {
		t.Errorf("%q: that is more than what belongs to %s", kinds(got), site1)
	}
	if names := s.knownNames(); !reflect.DeepEqual(names, []string{"example.org"}) {
		t.Errorf("known names: %v", names)
	}
	s.known(site1)
	if names := s.knownNames(); len(names) != 1 {
		t.Errorf("known names: %v, though one of them is excluded", names)
	}

	// And nothing of it gets there again.
	for _, reason := range []string{ReasonFirstSYN, ReasonSilentSYN, ReasonTCPStall, ReasonLateStall, ReasonClosedNoReply} {
		s := newNamesSim(t)
		s.names[40000] = site1
		excluded(s.cfg)
		if reason == ReasonSilentSYN {
			s.state.hasty.until = s.now.Add(time.Minute)
		}
		flow := accused[reason]
		switch reason {
		case ReasonFirstSYN:
			flow = accused[ReasonSilentSYN]
		case ReasonClosedNoReply:
			flow = func(int) Flow { return tcpFlow("CLOSE", 4, 1000, 2, 112) }
		}
		for i := 0; i < 20; i++ {
			s.wantNothing(s.tick(leaving(flow(i)), elsewhere(i)), reason+" of an excluded site")
			if len(s.asked) != 0 {
				t.Errorf("%s: asked %+v", reason, s.asked)
			}
		}
	}

	// Excluded while the check was under way.
	s = newNamesSim(t)
	s.tick(frozenDownload(19))
	s.names[40000] = site1
	_, asked := s.idle(3*time.Second, frozenDownload(19))
	if len(asked) != 1 {
		t.Fatalf("setup: asked %+v", asked)
	}
	excluded(s.cfg)
	s.wantNothing(s.answer(asked[0], directpath.Frozen, site1, true), "excluded by now")
}

// --- housekeeping ---

func TestNames_NoMoreThanSoMany(t *testing.T) {
	s := newNamesSim(t)
	for i := 0; i < maxNames+10; i++ {
		s.now = s.now.Add(time.Second)
		s.known(fmt.Sprintf("site%d.example.com", i))
	}
	list := s.state.KnownNames(s.cfg, s.now)
	if len(list) != maxNames || list[0].Name != fmt.Sprintf("site%d.example.com", maxNames+9) || list[maxNames-1].Name != "site10.example.com" {
		t.Errorf("%d names, from %+v to %+v", len(list), list[0], list[len(list)-1])
	}
}

func TestNamesRev(t *testing.T) {
	s := newNamesSim(t)
	rev := s.state.NamesRev()
	same := func(want bool, when string) {
		t.Helper()
		s.knownNames()
		next := s.state.NamesRev()
		if (next == rev) != want {
			t.Errorf("%s: rev went from %d to %d", when, rev, next)
		}
		rev = next
	}
	same(true, "nothing happened")
	s.known(site1)
	same(false, "a new one")
	s.known(site1)
	same(true, "proven again")
	s.state.fine(site1)
	same(true, "worked once")
	s.now = s.now.Add(nameLife)
	same(false, "too old")
	s.known(site1)
	same(false, "back again")
	s.cfg.RememberNames = false
	same(false, "switched off")
	if len(s.state.names) != 0 {
		t.Error("switched off, but not forgotten")
	}
}

func TestSaveState_KnownNames(t *testing.T) {
	s := newNamesSim(t)
	s.known(site1)
	s.state.fine(site1)
	path := filepath.Join(t.TempDir(), "state.json")
	if err := SaveState(path, s.state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	got, want := loaded.KnownNames(s.cfg, s.now), s.state.KnownNames(s.cfg, s.now)
	if len(got) != 1 || got[0].Name != site1 || got[0].Fine != 1 || !got[0].Proven.Equal(want[0].Proven) {
		t.Errorf("%+v, want %+v", got, want)
	}

	// What was waiting to be used still is.
	s.told(site1, newAddr)
	s.told(site1, "198.51.100.45")
	s.tick(toward(waitingFlow(), "198.51.100.45", 42000))
	s.tick(toward(waitingFlow(), "198.51.100.45", 42000))
	if err := SaveState(path, s.state); err != nil {
		t.Fatal(err)
	}
	if loaded, err = LoadState(path); err != nil || loaded.WaitingFor(newAddr) != site1 || loaded.WaitingFor("198.51.100.45") != "" {
		t.Errorf("%v, %+v", err, loaded.doubts)
	}
	s.state = loaded
	s.idle(time.Minute)
	s.use(42001, 443)

	// Written once, it is not written again until there is something new.
	if err := SaveState(path, s.state); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	written := func() bool {
		t.Helper()
		if err := SaveState(path, s.state); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return !fi.ModTime().Equal(past)
	}
	if written() {
		t.Error("the same again, on a flash memory")
	}
	s.known("example.org")
	if !written() {
		t.Error("not saved")
	}
}

// An address may be taken out of the redirect set for a site that we are not sure
// it belongs to. It must be possible to put it back for another one.
func TestDropMissing(t *testing.T) {
	const kept, gone = "198.51.100.1", "198.51.100.2"
	s := newNamesSim(t)
	s.known(site1)
	for _, addr := range []string{kept, gone} {
		s.state.OK[0].add(addr, s.now, time.Hour)
	}
	s.told(site1, newAddr)
	s.state.Blocks[0].add("198.51.100.0/24", s.now, time.Hour)
	s.state.Blocks[1].add("203.0.113.0/24", s.now, time.Hour)
	s.state.DropMissing([]string{kept, "203.0.113.0/24"})
	if len(s.state.Blocks[0]) != 0 || !s.state.Blocks[1].has("203.0.113.0/24", s.now) {
		t.Fatal("only the missing subnet should be forgotten")
	}
	s.wantTier(kept, TierConfirmed)
	s.wantTier(gone, "")
	s.wantTier(newAddr, "")
	wantKinds(t, "told again", s.told(site1, gone, newAddr), "+"+gone+" named/known-name, +"+newAddr+" named/known-name")
}
