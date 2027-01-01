package classifier

import (
	"sort"
	"time"
)

// What is blocked is a site, and what the redirect set holds are addresses. So a
// site that has just moved to another address, or answers with another of its
// many, used to have to prove itself all over again, each time with somebody
// waiting. Hence the memory for names: once it has turned out that a site is of no
// use directly and the tunnel helps, whatever address a client is told for it goes
// into the redirect set before the client gets to connect.
//
// The name is only a reason to assume the worst of an address, and the assumption
// is tested like any other: as soon as somebody uses the address, the router tries
// it directly under that name (ClrCheck), and gives it back if it works.

const (
	// maxNames is how many are remembered; the ones proven longest ago go first.
	maxNames = 512
	// nameLife is how long one is, unless a check finds the site blocked again.
	// Without the checks nothing ever would, see State.life.
	nameLife = 7 * 24 * time.Hour
	// maxFine is how many times in a row a site has to turn out to work directly
	// to be forgotten.
	maxFine = 3
	// maxNamed is how many addresses are taken from one answer.
	maxNamed = 16
)

// KnownName is a site that has proved to be blocked.
type KnownName struct {
	Name   string    `json:"-"`
	Proven time.Time // the latest time
	Fine   int       `json:",omitempty"` // how many checks in a row have found it working since
}

// Heard is what a client has just been told, or has asked for itself.
type Heard struct {
	Name  string
	Addrs []string // where it is
	// Flow is the connection that has asked for Name, or as much as there is
	// before there is one: the client, as its Src.
	Flow Flow
}

// NameSource is what the name of a connection's site rests on, the better the
// higher.
type NameSource int

const (
	NameUnknown NameSource = iota
	// NameGuess: somebody has reached that site at the same address lately.
	NameGuess
	// NameTold: the client has just been told that this is where the site is. As
	// long as the connection is new, that is what it is for.
	NameTold
	// NameAsked: the connection itself has asked for that name.
	NameAsked
)

// sureName is the name of the site that c goes to, "" if there is any doubt.
func sureName(cfg *Config, c directConn) string {
	if cfg.NameOf == nil {
		return ""
	}
	if name, from := cfg.NameOf(c.Flow); from == NameAsked {
		return name
	}
	return c.site
}

// life is how long a name is good for. With nobody to check the direct path, the
// tunnel answering says nothing about it, and the site has to be given a new
// chance as often as a confirmed address, see judgeOK.
func life(cfg *Config) time.Duration {
	if cfg.MaxChecks > 0 {
		return nameLife
	}
	return maxOKLifetime(cfg)
}

// learn notes that name has just proved to be blocked.
func (s *State) learn(cfg *Config, name string, now time.Time) []Action {
	if name == "" || !memorable(cfg, name) {
		return nil
	}
	_, known := s.names[name]
	if !known && len(s.names) >= maxNames {
		oldest := ""
		for n, k := range s.names {
			if oldest == "" || k.Proven.Before(s.names[oldest].Proven) {
				oldest = n
			}
		}
		delete(s.names, oldest)
	}
	s.names[name] = KnownName{Proven: now}
	if known {
		return nil
	}
	s.namesRev++
	return []Action{{Kind: ActionRemember, Name: name}}
}

// fine notes that name has just been reached directly.
func (s *State) fine(name string) []Action {
	k, known := s.names[name]
	if !known {
		return nil
	}
	if k.Fine++; k.Fine < maxFine {
		s.names[name] = k
		return nil
	}
	return s.forget(name, ReasonWorksDirectly)
}

func (s *State) forget(name, reason string) []Action {
	delete(s.names, name)
	s.namesRev++
	return []Action{{Kind: ActionForget, Name: name, Reason: reason}}
}

// memorable reports whether the operator lets us remember name.
func memorable(cfg *Config, name string) bool {
	return cfg.RememberNames && !excludedName(cfg, name) && (cfg.RoutedElsewhere == nil || !cfg.RoutedElsewhere(name))
}

// NamesRev is another number whenever there are other names than before.
func (s *State) NamesRev() int { return s.namesRev }

// KnownNames are the names that count at the moment, the ones proven last first.
// Those that no longer do are forgotten.
func (s *State) KnownNames(cfg *Config, now time.Time) (names []KnownName) {
	for n, k := range s.names {
		if !memorable(cfg, n) || now.Sub(k.Proven) >= life(cfg) {
			delete(s.names, n)
			s.namesRev++
			continue
		}
		k.Name = n
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		if !names[i].Proven.Equal(names[j].Proven) {
			return names[i].Proven.After(names[j].Proven)
		}
		return names[i].Name < names[j].Name
	})
	return names
}

// ClrNamed puts the addresses of a known name into the redirect set. There they
// wait for somebody to connect, and are forgotten if nobody does.
//
// Only for a name that a client of the LAN was heard to ask for or to connect
// to, like every other classification (Config.LANSubnets). The capture sees
// what leaves by the WAN, and the DNS answers of every segment: a device of the
// guest network is not redirected by the rule, which goes by the interface, so
// what it looks up must not decide what is in the set that the home network's
// connections are matched against. Where nobody knows who asked -- a DNS answer
// over IPv6 -- it counts as before.
func ClrNamed(cfg *Config, state *State, h Heard, now time.Time) []Action {
	if h.Flow.Src != "" && !fromLAN(cfg, h.Flow.Src) {
		return nil
	}
	k, known := state.names[h.Name]
	if !known || !memorable(cfg, h.Name) || now.Sub(k.Proven) >= life(cfg) {
		return nil
	}
	var actions []Action
	for _, dst := range h.Addrs[:min(len(h.Addrs), maxNamed)] {
		if isPrivateDst(dst) || isExcludedDst(cfg, dst) {
			continue
		}
		if _, tier := state.tierOf(dst, now); tier == "" {
			// It works after all, or not even through the tunnel.
			if !candidateOK(state, dst, now) || now.Before(state.idle[site{dst, httpsPort, h.Name}].until) {
				continue
			}
			state.doubts[dst] = waitingFor(h.Name, now)
		} else if !state.doubts[dst].unused || state.Test[0].at(dst, now).Sub(now) > cfg.ProvenTTL/2 {
			dst = "" // it is there for good reasons, or for long enough
		}
		if dst != "" {
			state.Test[0].add(dst, now, cfg.ProvenTTL)
			actions = append(actions, Action{Kind: ActionAddIP, IP: dst, TTL: cfg.ProvenTTL, Flow: h.Flow, Tier: TierNamed, Reason: ReasonKnownName, Name: h.Name})
		}
	}
	if h.Flow.SPort != 0 && h.Flow.L4Proto == 6 {
		// Too late for this connection, which is on its way already. It would
		// only get stuck.
		if _, tier := state.tierOf(h.Flow.Dst, now); tier != "" {
			actions = append(actions, state.tear(h.Flow))
		}
	}
	return actions
}

// waitingFor is all that can be said of an address that is in the redirect set
// for name, before somebody has connected to it.
func waitingFor(name string, now time.Time) doubt {
	return doubt{begun: now, proven: true, name: name, byName: true, unused: true}
}

// WaitingFor returns the site that addr is in the redirect set for, "" if that is
// not, or not any more, the only reason.
func (s *State) WaitingFor(addr string) string {
	if d := s.doubts[addr]; d.unused {
		return d.name
	}
	return ""
}

const httpsPort = 443

// used is for an address that is in the redirect set for its name alone, and
// that somebody has now connected to. From here on it is on probation like any
// other, and the first thing to come is the check: under that name, and on the
// port that names are blocked on, even if the client was going to be sent there
// by port 80 first.
func (s *State) used(cfg *Config, n tunnelNews, now time.Time) []Action {
	d := s.doubts[n.dst]
	if !d.unused {
		return nil
	}
	d.unused, d.begun = false, now
	s.doubts[n.dst] = d
	s.Test[0].add(n.dst, now, cfg.ProvenTTL)
	if cfg.MaxChecks > 0 && cfg.WANAddr != "" {
		f := n.flow
		f.DPort = httpsPort
		s.checks[n.dst] = check{reason: ReasonKnownName, flow: f, name: d.name, nameSure: true, pause: pause{until: now}, cleared: s.checks[n.dst].cleared}
	}
	return []Action{{Kind: ActionAddIP, IP: n.dst, TTL: cfg.ProvenTTL, Flow: n.flow, Tier: TierProbation, Reason: ReasonKnownName, Name: d.name}}
}

// stragglers tears down the connections that set out before their address got into
// the redirect set, and are in trouble now. What the client sends next goes into
// the tunnel.
func stragglers(cfg *Config, state *State, now time.Time) []Action {
	var actions []Action
	for _, f := range state.direct.seen {
		if f.L4Proto != 6 || f.torn || f.abandoned(cfg, now) || !(f.unanswered(cfg, now) || state.stuck(cfg, f, now)) {
			continue
		}
		if _, tier := state.tierOf(f.Dst, now); tier != "" {
			actions = append(actions, state.tear(f.Flow))
		}
	}
	return actions
}
