// Package dnswatch listens to what the DNS servers answer the clients at home:
// the router's own resolver, and any other that is asked in plain text. It is
// how the router learns which site an address belongs to before anybody connects
// to it. Answers over DoH and DoT stay hidden.
//
// It only listens, on a packet socket: no firewall rules, no kernel modules, and
// nothing that a client could notice.
package dnswatch

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Answer is one answer that gave a name IPv4 addresses.
type Answer struct {
	Client string   // who had asked; "" if over IPv6, which tells nothing about the address it connects from
	Name   string   // what it had asked for, in lower case and without the last dot
	Addrs  []string // in the order of the answer
}

const (
	dnsPort = 53
	udp     = 17
)

// Parse reads one IP packet, header included. ok is false for everything but an
// Answer.
func Parse(p []byte) (a Answer, ok bool) {
	msg, client := payload(p)
	if msg == nil {
		return Answer{}, false
	}
	var m dnsmessage.Parser
	h, err := m.Start(msg)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return Answer{}, false
	}
	q, err := m.Question()
	if err != nil || q.Type != dnsmessage.TypeA || q.Class != dnsmessage.ClassINET {
		return Answer{}, false
	}
	name, ok := hostName(q.Name.String())
	if !ok || m.SkipAllQuestions() != nil {
		return Answer{}, false
	}
	a = Answer{Client: client, Name: name}
	// The addresses may be those of another name that this one is an alias of.
	for {
		rh, err := m.AnswerHeader()
		if err != nil {
			break // the end, or something broken: what has been read so far is fine
		}
		if rh.Type != dnsmessage.TypeA || rh.Class != dnsmessage.ClassINET {
			if m.SkipAnswer() != nil {
				break
			}
			continue
		}
		r, err := m.AResource()
		if err != nil {
			break
		}
		a.Addrs = append(a.Addrs, netip.AddrFrom4(r.A).String())
	}
	return a, len(a.Addrs) > 0
}

// payload returns what a UDP packet from port 53 carries, nil for any other one,
// and the IPv4 address that it goes to.
func payload(p []byte) (msg []byte, client string) {
	var dgram []byte
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		head := int(p[0]&15) * 4
		if p[9] != udp || head < 20 || len(p) < head || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 { // in fragments
			return nil, ""
		}
		dgram, client = p[head:], netip.AddrFrom4([4]byte(p[16:20])).String()
	case len(p) >= 40 && p[0]>>4 == 6 && p[6] == udp:
		dgram = p[40:]
	default:
		return nil, ""
	}
	if len(dgram) < 8 || binary.BigEndian.Uint16(dgram) != dnsPort {
		return nil, ""
	}
	size := int(binary.BigEndian.Uint16(dgram[4:]))
	if size < 8 || size > len(dgram) {
		return nil, ""
	}
	return dgram[8:size], client
}

// hostName is s the way names are written everywhere else here, if it can be the
// name of a site at all.
func hostName(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) > 253 || !strings.Contains(s, ".") {
		return "", false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return "", false
		}
	}
	return s, true
}
