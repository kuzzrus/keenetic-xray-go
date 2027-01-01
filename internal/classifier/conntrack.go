// Package classifier is a native Go port of Susanin.Keenetic's
// conntrack-based blocked-destination detector (github.com/R17a/
// Susanin.Keenetic, MIT, pinned v0.3.8 -- src/classifier.c, src/
// conntrack.c, src/state.c, src/config.c) for Susanin Phase 2 (see
// docs/HANDOFF-susanin.md). Pure logic: this package never shells out or
// touches the filesystem beyond reading /proc/net/nf_conntrack --
// internal/adaptiveroute (ipset) and internal/keenetic (conntrack -D)
// carry out the Actions a classification pass returns.
//
// One deliberate divergence from upstream throughout: upstream tells
// "did this connection go through me" apart via a conntrack mark its own
// mark+policy-routing dataplane sets. This project's dataplane
// (internal/adaptiveroute) is plain iptables REDIRECT -- it never marks
// anything -- but it leaves a trace of its own: the replies to a redirected
// connection come from xray's port (see viaTunnel in evidence.go). Until
// 2026-12-27 this port asked State instead ("is the address in the redirect
// set"), which is not the same question: a connection opened before the
// address got there is still direct.
//
// What counts as an answer differs, too. Upstream routes packets, so a reply
// it sees is the far end's. Here xray terminates the connection and accepts it
// no matter what, so ClrJudge goes by the data that came back.
//
// A second, additive divergence with no upstream equivalent at all:
// ClrBlockPromote. Upstream classifies one address at a time with no
// notion of a containing network; this port adds a network-level pass on
// top for large, fast-rotating CDNs (Instagram/Facebook, Netflix, ...)
// where per-IP reactive detection structurally can't keep up with how
// many addresses a single page load touches -- confirmed live on real
// hardware. See ClrBlockPromote's own doc comment.
package classifier

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
)

// Flow mirrors upstream's ct_flow (src/conntrack.h) -- one parsed line
// from /proc/net/nf_conntrack.
type Flow struct {
	L4Proto        int    // 6=tcp, 17=udp (icmp/others are parsed but never classified)
	Proto          string // "tcp"/"udp"/"icmp"
	Src, Dst       string
	SPort, DPort   uint
	RSPort, RDPort uint   // reply-direction ports
	RDst           string // where the replies go: this router's own address on the way out, once it has masqueraded the connection
	TCPState       string // tcp only: SYN_SENT/ESTABLISHED/CLOSE/...
	OP, OB         uint64 // original-direction packets/bytes
	RP, RB         uint64 // reply-direction packets/bytes
	CTMark         uint64
	HasReply       bool
	FastNAT        bool
}

// DefaultConntrackPath is where ScanConntrack reads from when given "".
const DefaultConntrackPath = "/proc/net/nf_conntrack"

// ParseConntrackLine parses one /proc/net/nf_conntrack line, mirroring
// upstream's conntrack_parse_line (src/conntrack.c) field for field:
//   - the first src=/dst= pair is the original direction's. A NAT'd/
//     bidirectional entry repeats both with the reply tuple, of which this
//     needs only the ports and, unlike upstream, the dst;
//   - sport=/dport=/packets=/bytes= alternate original then reply on
//     their second occurrence;
//   - the TCP state is read positionally, the 6th whitespace-separated
//     field, and only once the protocol is already known to be tcp --
//     matches the fixed `<nfproto> <nfproto_num> tcp 6 <timeout> <state>
//     ...` preamble nf_conntrack actually writes for TCP entries (a UDP
//     entry has no state field there at all, so the l4proto==6 guard is
//     what keeps this from misreading a UDP line's 6th field as one).
func ParseConntrackLine(line string) (Flow, bool) {
	var f Flow
	var seenSrc, seenDst, seenSPort, seenDPort, seenPackets, seenBytes bool

	// Cut tokens in place: this runs for every connection of the router twice a
	// second, and strings.Fields would allocate a slice for each of them.
	for i := 0; ; i++ {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			break
		}
		tok := line
		if end := strings.IndexByte(line, ' '); end >= 0 {
			tok, line = line[:end], line[end:]
		} else {
			line = ""
		}
		switch {
		case strings.HasPrefix(tok, "src="):
			if !seenSrc {
				f.Src, seenSrc = tok[4:], true
			}
		case strings.HasPrefix(tok, "dst="):
			if !seenDst {
				f.Dst, seenDst = tok[4:], true
			} else {
				f.RDst = tok[4:]
			}
		case strings.HasPrefix(tok, "sport="):
			v, _ := strconv.ParseUint(tok[6:], 10, 32)
			if !seenSPort {
				f.SPort, seenSPort = uint(v), true
			} else {
				f.RSPort = uint(v)
			}
		case strings.HasPrefix(tok, "dport="):
			v, _ := strconv.ParseUint(tok[6:], 10, 32)
			if !seenDPort {
				f.DPort, seenDPort = uint(v), true
			} else {
				f.RDPort = uint(v)
			}
		case strings.HasPrefix(tok, "packets="):
			v, _ := strconv.ParseUint(tok[8:], 10, 64)
			if !seenPackets {
				f.OP, seenPackets = v, true
			} else {
				f.RP = v
			}
		case strings.HasPrefix(tok, "bytes="):
			v, _ := strconv.ParseUint(tok[6:], 10, 64)
			if !seenBytes {
				f.OB, seenBytes = v, true
			} else {
				f.RB = v
			}
		case strings.HasPrefix(tok, "mark="):
			// Base 0: accepts a bare decimal or a "0x..." hex value,
			// same as upstream's strtoul(tok+5, NULL, 0).
			v, _ := strconv.ParseUint(tok[5:], 0, 64)
			f.CTMark = v
		case tok == "tcp" || tok == "udp" || tok == "icmp":
			f.Proto = tok
			switch tok {
			case "tcp":
				f.L4Proto = 6
			case "udp":
				f.L4Proto = 17
			default:
				f.L4Proto = 1
			}
		case i == 5 && f.L4Proto == 6:
			f.TCPState = tok
		case strings.Contains(tok, "FASTNAT"):
			f.FastNAT = true
		}
	}

	f.HasReply = f.RP > 0
	if f.Proto == "" || f.Dst == "" || f.Src == "" {
		return Flow{}, false
	}
	return f, true
}

// ScanConntrack reads and parses every valid line from path (""
// defaults to DefaultConntrackPath). Invalid lines (conntrack_parse_line
// returning false upstream) are silently skipped, same as upstream.
func ScanConntrack(path string) ([]Flow, error) {
	return scanConntrack(path, nil, &lastScan)
}

// ScanWebConntrack is ScanConntrack for the passes of this package, which look at
// nothing but the connections to a web port (promotableDst). On a router with a
// torrent client those are a few in a table of thousands, and the table is read
// twice a second: a line that has no such port in it is dropped before it costs a
// string and a parse.
func ScanWebConntrack(path string) ([]Flow, error) {
	return scanConntrack(path, webLine, &lastWebScan)
}

// The ports of promotableDst, as a line has them. The reply tuple has a dport of
// its own -- the client's source port -- so a line that gets past this need not be
// one of theirs: what matters is that none of theirs is stopped.
var (
	dportHTTPS = []byte(" dport=443")
	dportHTTP  = []byte(" dport=80")
)

func webLine(line []byte) bool {
	return hasField(line, dportHTTPS) || hasField(line, dportHTTP)
}

// hasField reports whether line has field, which begins with a space, as a whole
// token: " dport=80" is not in " dport=8080".
func hasField(line, field []byte) bool {
	for {
		i := bytes.Index(line, field)
		if i < 0 {
			return false
		}
		line = line[i+len(field):]
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			return true
		}
	}
}

// scanConntrack is both of them. keep, unless nil, sees every line before it is
// parsed; hint is how many flows the last scan of its kind has found.
func scanConntrack(path string, keep func([]byte) bool, hint *atomic.Int64) ([]Flow, error) {
	if path == "" {
		path = DefaultConntrackPath
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// bufio.Scanner's default 64KiB max line length is already far more
	// generous than upstream's own fixed 4KiB fgets() buffer -- no real
	// nf_conntrack line comes anywhere close to either.
	last := hint.Load()
	flows := make([]Flow, 0, last+last/8)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if keep != nil && !keep(sc.Bytes()) {
			continue
		}
		flow, ok := ParseConntrackLine(sc.Text())
		if !ok || (keep != nil && !promotableDst(flow.L4Proto == 17, flow.DPort)) {
			continue
		}
		flows = append(flows, flow)
	}
	hint.Store(int64(len(flows)))
	return flows, sc.Err()
}

// lastScan is how many flows the latest scan has found. The next one will find
// about as many: growing the list step by step instead makes twice the garbage,
// and that twice a second. lastWebScan is the same for ScanWebConntrack.
var lastScan, lastWebScan atomic.Int64
