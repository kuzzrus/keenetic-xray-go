// Package directpath finds out what becomes of a connection to a web server
// that does not go through the tunnel. Adaptive routing otherwise only has the
// clients' own connections to go by, and those show that something went wrong,
// not where: a site that is down, a moment without internet and a blocked
// address look much alike from there, and one kind of blocking cannot be told
// from a connection that simply has nothing more to say.
//
// That kind is the freeze: for addresses of most foreign hosting providers,
// Russian ISPs let 25 packets through in either direction and drop everything
// after that, without a reset (net4people/bbs#490 and hyperion-cs/dpi-checkers
// worked out the rule; docs/HANDOFF-susanin.md has our own measurements). A
// page that loads 16 KB and hangs is what the user sees of it. How much the
// packets carry makes no difference, so the check costs next to nothing: one
// ordinary little request, cut into more packets than the freeze lets pass.
//
// It has to be made under the name the clients use. The same address can be
// frozen for one name and fine for another: there is a list of names that are
// exempt.
package directpath

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/l7sni"
)

// Target is what to connect to.
type Target struct {
	IP   string
	Port uint // 80 is plain HTTP, everything else is taken for TLS
	// Name is the host name the clients ask for, "" when it is not known. A
	// check without it can only tell how the address is treated, not whether
	// one of the names behind it is blocked, or exempt from the freeze.
	Name string
}

// Verdict is how far the connection got.
type Verdict string

const (
	// Unknown: no opinion. The server hung up early or would not talk to us, or
	// the connection to the provider went down in the middle.
	Unknown Verdict = "unknown"
	// Works: it carried more packets than the freeze lets through.
	Works Verdict = "works"
	// Frozen: it worked, and then nothing got through any more -- while a new
	// connection to the same address did.
	Frozen Verdict = "frozen"
	// NoAnswer: the server accepts connections, but the TLS handshake gets stuck
	// in them, usually right after the hello.
	NoAnswer Verdict = "no-answer"
	// Reset: the TLS hello was answered with a reset.
	Reset Verdict = "reset"
	// NoConnect: not even the attempt to connect was answered. Says something
	// about the address only if others were being answered at that moment, which
	// is for the caller to know.
	NoConnect Verdict = "no-connect"
)

// Result is what one check found.
type Result struct {
	Verdict Verdict
	Detail  string // what led to it, for the log
	Name    string // the host name it is about: Target's, or one that the server gave
	Took    time.Duration
}

const (
	// pieces is how many packets the request goes out in. With those of the
	// handshakes that makes some 45.
	pieces = 40
	// enough is how many a connection must have carried for us to say that it
	// does not freeze.
	enough = 32
)

// Checker holds the timing. The zero value is not usable, see New.
type Checker struct {
	Connect time.Duration // for the SYN to be answered; long enough for two repeats of it
	Answer  time.Duration // for the TLS hello to be answered
	Quiet   time.Duration // without a single acknowledgement: the connection is stuck
	Burst   int           // pieces sent before waiting for their acknowledgement
	Pause   time.Duration // between two of them, or the kernel would merge them (tcp_autocorking)

	dial func(ctx context.Context, addr string) (net.Conn, error)
	wire func(net.Conn) (wireState, bool)
}

// New returns a Checker with the timing for real networks.
func New() *Checker {
	d := &net.Dialer{KeepAlive: -1}
	return &Checker{
		Connect: 4 * time.Second,
		Answer:  4 * time.Second,
		Quiet:   2500 * time.Millisecond,
		Burst:   8, // the initial congestion window is 10
		Pause:   2 * time.Millisecond,
		dial: func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp4", addr)
		},
		wire: readWire,
	}
}

// wireState is what the kernel knows about a connection's own packets.
type wireState struct {
	open    bool   // neither side has reset it
	unacked int    // sent and not acknowledged
	retries int    // repeats in a row that got no acknowledgement either
	acked   uint64 // bytes the other side has acknowledged
	sent    int    // packets sent, repeats not counted
}

// Check connects to t past the tunnel, as any connection the router itself
// opens, and reports how far it gets. The server sees at most one request for
// the headers of its front page, which is what any link preview does.
//
// Without a name everything that is exempt from the freeze looks frozen as well.
// The next best thing to the name that the clients use is the one in the
// server's certificate, so a second try under that has the last word.
func (c *Checker) Check(ctx context.Context, t Target) Result {
	start := time.Now()
	r, server := c.try(ctx, t)
	r.Name = t.Name
	if r.Verdict == Frozen && t.Name == "" && server != "" {
		t.Name = server
		if again, _ := c.try(ctx, t); again.Verdict == Frozen || again.Verdict == Works {
			r = again
			r.Name = server
		}
	}
	r.Took = time.Since(start)
	return r
}

// try makes one connection to t and also returns a name that the server goes by,
// if it gave one.
func (c *Checker) try(ctx context.Context, t Target) (r Result, server string) {
	conn, err := c.connect(ctx, t)
	if err != nil {
		if isTimeout(err) && ctx.Err() == nil {
			return Result{Verdict: NoConnect, Detail: "no answer to the attempt to connect"}, ""
		}
		return unknown("connecting: %s", cause(err)), ""
	}
	defer conn.Close()
	if t.Port == 80 {
		return c.send(ctx, t, conn, conn), ""
	}
	tc := tls.Client(conn, tlsConfig(t.Name))
	// Should the answer take its time, see whether the internet is there at all:
	// now, and at the first attempt, for the hello will be repeated after that.
	accepted := make(chan bool, 1)
	second := time.AfterFunc(c.Answer/4, func() { accepted <- c.stillConnects(ctx, t, c.Answer/4) })
	defer second.Stop()
	_ = conn.SetDeadline(time.Now().Add(c.Answer))
	if err := tc.HandshakeContext(ctx); err != nil {
		return c.noHandshake(ctx, err, accepted), ""
	}
	_ = conn.SetDeadline(time.Time{})
	return c.send(ctx, t, conn, tc), certName(tc.ConnectionState())
}

// certName is the first host name in the server's certificate, "" if that is not
// one: nobody has vouched for it, and it goes into the log.
func certName(s tls.ConnectionState) string {
	if len(s.PeerCertificates) == 0 || len(s.PeerCertificates[0].DNSNames) == 0 {
		return ""
	}
	name, _ := l7sni.NormalizeHostname(strings.TrimPrefix(s.PeerCertificates[0].DNSNames[0], "*."))
	return name
}

// send sends a request to server in pieces and watches conn, the TCP connection
// underneath, for how many of them arrive.
func (c *Checker) send(ctx context.Context, t Target, conn, server net.Conn) Result {
	through := 0 // packets known to have arrived
	for i, piece := range request(t) {
		if _, err := server.Write(piece); err != nil {
			return carried(through, "the server hung up")
		}
		if i%c.Burst != 0 && i != pieces {
			time.Sleep(c.Pause)
			continue
		}
		if r, ended := c.arrived(ctx, t, conn, &through); ended {
			return r
		}
	}
	return carried(through, "")
}

// carried is the verdict on a connection that did not get stuck: it has to have
// carried enough packets for that to mean anything.
func carried(n int, end string) Result {
	r := Result{Verdict: Works, Detail: fmt.Sprintf("%d packets got through", n)}
	if n < enough {
		r.Verdict = Unknown
	}
	if end != "" {
		r.Detail += ", then " + end
	}
	return r
}

func (c *Checker) connect(ctx context.Context, t Target) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Connect)
	defer cancel()
	return c.dial(ctx, net.JoinHostPort(t.IP, strconv.FormatUint(uint64(t.Port), 10)))
}

// noHandshake says what a failed TLS handshake means. accepted tells whether
// another connection was accepted while it was stuck.
func (c *Checker) noHandshake(ctx context.Context, err error, accepted <-chan bool) Result {
	switch {
	case ctx.Err() != nil:
		return unknown("stopped")
	case errors.Is(err, syscall.ECONNRESET):
		return Result{Verdict: Reset, Detail: "reset in answer to the TLS hello"}
	case !isTimeout(err):
		return unknown("TLS: %s", cause(err))
	case !<-accepted:
		return unknown("the TLS handshake got stuck, but new connections are not accepted either")
	}
	return Result{Verdict: NoAnswer, Detail: "the TLS handshake got stuck"}
}

// stillConnects reports whether the server accepts another connection within
// this time: with the connection to the provider gone, it would not.
func (c *Checker) stillConnects(ctx context.Context, t Target, within time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	conn, err := c.connect(ctx, t)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// arrived waits until everything sent has been acknowledged. If that does not
// happen, or cannot be told, ended is true and r says why. through is raised to
// the number of packets that have got there.
//
// The connection counts as frozen once nothing at all has been acknowledged for
// c.Quiet, two repeats included. A moment without internet looks like that, too,
// so another connection has to be accepted meanwhile, and a repeat sent after
// that has to get lost as well.
func (c *Checker) arrived(ctx context.Context, t Target, conn net.Conn, through *int) (r Result, ended bool) {
	var (
		acked    uint64
		accepted bool      // the other connection was, since the latest acknowledgement
		before   int       // the repeats until then
		repeated time.Time // when the first one after that was seen
	)
	for since := time.Now(); ; {
		w, ok := c.wire(conn)
		if ok && w.retries == 0 { // the kernel merges what it repeats, and the count is off
			*through = max(*through, w.sent-w.unacked)
		}
		quiet := time.Since(since)
		switch {
		case !ok:
			return unknown("the kernel does not say what became of the packets"), true
		case !w.open:
			return carried(*through, "the server hung up"), true
		case w.unacked == 0:
			return r, false
		case ctx.Err() != nil:
			return unknown("stopped"), true
		case w.acked > acked:
			acked, since, accepted, repeated = w.acked, time.Now(), false, time.Time{}
		case !accepted && quiet >= c.Quiet/4:
			if !c.stillConnects(ctx, t, c.Connect) {
				return unknown("stuck, but new connections are not accepted either"), true
			}
			w, _ = c.wire(conn)
			accepted, before = true, w.retries
		case accepted && repeated.IsZero() && w.retries > before:
			repeated = time.Now()
		case quiet >= c.Quiet && w.retries >= 2 && !repeated.IsZero() && time.Since(repeated) >= c.Quiet/5:
			return Result{Verdict: Frozen, Detail: fmt.Sprintf("nothing got through after packet %d", *through)}, true
		case quiet >= 4*c.Quiet:
			return unknown("stuck, but too few repeats to be sure"), true
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// tlsConfig asks for as little as possible: a hello that fits into one packet,
// and no opinion about the certificate -- nothing secret is sent, and the
// question is whether the packets arrive, not who gets them.
func tlsConfig(name string) *tls.Config {
	return &tls.Config{
		ServerName:         name,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

// request asks for the headers of t's front page, one packet for each piece. The
// first says all that a filter goes by, the rest only make up the number.
func request(t Target) [][]byte {
	host := t.Name
	if host == "" {
		host = t.IP
	}
	const rest = "User-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Language: en\r\nConnection: close\r\n\r\n"
	out := [][]byte{[]byte("HEAD / HTTP/1.1\r\nHost: " + host + "\r\n")}
	for i := 0; i < pieces; i++ {
		out = append(out, []byte(rest[i*len(rest)/pieces:(i+1)*len(rest)/pieces]))
	}
	return out
}

func unknown(format string, args ...any) Result {
	return Result{Verdict: Unknown, Detail: fmt.Sprintf(format, args...)}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// cause is err without the addresses that net puts in front of it.
func cause(err error) string {
	if errors.Is(err, io.EOF) {
		return "connection closed"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	return s
}

// LocalAddr is the address that a connection to the internet leaves this router
// with, "" while there is no way there. It only asks for the route: opening a
// UDP socket sends nothing.
func LocalAddr() string {
	conn, err := net.Dial("udp4", "192.0.2.1:9") // reserved for documentation, so nobody has a route of its own for it
	if err != nil {
		return ""
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}
