package directpath

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// line is a connection to a test server that loses packets the way the wire
// between them would, and says about it what the kernel would. The bytes do
// arrive -- which nobody but the server ever finds out.
type line struct {
	net.Conn
	net    *network
	exempt bool

	mu    sync.Mutex
	sent  int
	stuck time.Time // when the first packet went missing
}

func (l *line) Write(b []byte) (int, error) {
	l.mu.Lock()
	l.sent++
	if l.net.freezeAt > 0 && !l.exempt && l.sent > l.net.freezeAt && l.stuck.IsZero() {
		l.stuck = time.Now()
	}
	l.mu.Unlock()
	return l.Conn.Write(b)
}

// network is what lies between the checker and the server.
type network struct {
	freezeAt int   // packets that get through; 0 is no limit
	exempt   int32 // connections from this one on have no limit; 0 is none
	recovers bool  // a freeze ends when somebody opens another connection
	slow     bool  // ... or some time later, at the next repeat
	merges   int   // writes the kernel makes one packet of
	mute     bool  // the kernel does not tell
	resets   bool  // a frozen connection gets reset in the end
	dials    atomic.Int32
	dialsOK  int32 // connections that can be opened; 0 is no limit
}

func (n *network) wire(c net.Conn) (wireState, bool) {
	l := c.(*line)
	l.mu.Lock()
	defer l.mu.Unlock()
	w := wireState{open: true, sent: 2 + l.sent/max(n.merges, 1)} // the TCP handshake takes two
	if n.mute {
		return w, false
	}
	over := n.dials.Load() > 1 && (n.recovers || (n.slow && time.Since(l.stuck) > 25*time.Millisecond))
	if gone := l.stuck; !gone.IsZero() && !over {
		if n.resets && time.Since(gone) > 5*time.Millisecond {
			return wireState{sent: w.sent}, true
		}
		w.unacked, w.retries = l.sent-n.freezeAt, int(time.Since(gone)/(5*time.Millisecond))
		if n.slow { // the next one is a long way off
			w.retries = min(w.retries, 1)
		}
	}
	w.acked = uint64(w.sent - w.unacked)
	return w, true
}

func (n *network) checker(t *testing.T, server string) (*Checker, Target) {
	t.Helper()
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	c := New()
	c.Connect, c.Answer, c.Quiet, c.Pause = 300*time.Millisecond, 1200*time.Millisecond, 30*time.Millisecond, 0
	c.dial = func(ctx context.Context, addr string) (net.Conn, error) {
		k := n.dials.Add(1)
		if n.dialsOK > 0 && k > n.dialsOK {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		// Whatever port the check is for, this is where the server listens.
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", server)
		if err != nil {
			return nil, err
		}
		return &line{Conn: conn, net: n, exempt: n.exempt > 0 && k >= n.exempt}, nil
	}
	c.wire = n.wire
	return c, Target{IP: host, Port: uint(p), Name: "site.example"}
}

// webServer answers like any web server and records the requests it got.
func webServer(t *testing.T, withTLS bool) (addr string, got func() []*http.Request) {
	t.Helper()
	var mu sync.Mutex
	var reqs []*http.Request
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs = append(reqs, r)
		mu.Unlock()
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if withTLS {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), func() []*http.Request {
		mu.Lock()
		defer mu.Unlock()
		return append([]*http.Request(nil), reqs...)
	}
}

// rawServer hands every connection it accepts to serve.
func rawServer(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go serve(c)
		}
	}()
	return ln.Addr().String()
}

func reset(c net.Conn) {
	_ = c.(*net.TCPConn).SetLinger(0)
	c.Close()
}

func check(t *testing.T, c *Checker, target Target, want Verdict, detail string) Result {
	t.Helper()
	r := c.Check(context.Background(), target)
	if r.Verdict != want || !strings.Contains(r.Detail, detail) {
		t.Fatalf("got %q (%s), want %q (%s)", r.Verdict, r.Detail, want, detail)
	}
	return r
}

func TestWorks(t *testing.T) {
	addr, got := webServer(t, true)
	n := &network{}
	c, target := n.checker(t, addr)
	check(t, c, target, Works, "packets got through")
	if k := n.dials.Load(); k != 1 {
		t.Errorf("a healthy site was connected to %d times", k)
	}
	// The pieces have to add up to a request that any server understands.
	waitFor(t, func() bool { return len(got()) == 1 })
	if r := got()[0]; r.Method != "HEAD" || r.URL.Path != "/" || r.Host != "site.example" || r.TLS.ServerName != "site.example" {
		t.Errorf("the server got %s %s for %q, TLS name %q", r.Method, r.URL.Path, r.Host, r.TLS.ServerName)
	}
}

func TestWorksWithoutNameOrTLS(t *testing.T) {
	addr, got := webServer(t, false)
	n := &network{}
	c, target := n.checker(t, addr)
	target.Port, target.Name = 80, ""
	check(t, c, target, Works, "packets got through")
	waitFor(t, func() bool { return len(got()) == 1 })
	if r := got()[0]; r.Host != target.IP {
		t.Errorf("Host = %q, want the address %s", r.Host, target.IP)
	}
}

// The freeze as the providers do it: 25 packets, then silence, and a new
// connection starts from zero again.
func TestFrozen(t *testing.T) {
	for _, plain := range []bool{false, true} {
		addr, _ := webServer(t, !plain)
		n := &network{freezeAt: 25}
		c, target := n.checker(t, addr)
		if plain {
			target.Port = 80
		}
		if r := check(t, c, target, Frozen, "nothing got through after packet"); r.Took < c.Quiet || r.Name != target.Name {
			t.Errorf("frozen after only %v, about %q", r.Took, r.Name)
		}
		if k := n.dials.Load(); k != 2 {
			t.Errorf("%d connections, want the frozen one and the one that shows the address is there", k)
		}
	}
}

// Nobody knows which name the clients use. The certificate has one: that may be
// exempt from the freeze, and it makes the log and the list easier to read.
func TestFrozenWithoutAName(t *testing.T) {
	addr, _ := webServer(t, true)
	const certified = "example.com" // in every certificate of httptest
	for name, tc := range map[string]struct {
		net      *network
		port     uint // 0 is the server's own
		want     Verdict
		wantName string
		dials    int32
	}{
		"frozen under any name":      {&network{freezeAt: 25}, 0, Frozen, certified, 4},
		"exempt":                     {&network{freezeAt: 25, exempt: 3}, 0, Works, certified, 3},
		"no answer the second time":  {&network{freezeAt: 25, dialsOK: 2}, 0, Frozen, "", 3},
		"works, so there is no need": {&network{}, 0, Works, "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			c, target := tc.net.checker(t, addr)
			target.Name = ""
			r := check(t, c, target, tc.want, "packet")
			if r.Name != tc.wantName || tc.net.dials.Load() != tc.dials {
				t.Errorf("about %q after %d connections, want %q after %d", r.Name, tc.net.dials.Load(), tc.wantName, tc.dials)
			}
		})
	}

	plain, _ := webServer(t, false)
	c, target := (&network{freezeAt: 25}).checker(t, plain)
	target.Port, target.Name = 80, ""
	if r := check(t, c, target, Frozen, "nothing got through"); r.Name != "" {
		t.Errorf("about %q, but nobody gave a name", r.Name)
	}
}

// Everything that looks like a freeze and is none.
func TestNotFrozen(t *testing.T) {
	for name, tc := range map[string]struct {
		net    *network
		want   Verdict
		detail string
	}{
		"the internet went down in the middle": {&network{freezeAt: 25, dialsOK: 1}, Unknown, "not accepted either"},
		"a stall that ended by itself":         {&network{freezeAt: 25, recovers: true}, Works, "packets got through"},
		// New connections are accepted again before the old one has noticed.
		"a moment without internet": {&network{freezeAt: 25, slow: true}, Works, "packets got through"},
		"the server lost patience":  {&network{freezeAt: 25, resets: true}, Unknown, "the server hung up"},
		"the kernel does not tell":  {&network{mute: true}, Unknown, "the kernel does not say"},
		// Merged into fewer packets than the freeze lets through, the request
		// proves nothing by getting there.
		"too few packets": {&network{merges: 3}, Unknown, "packets got through"},
	} {
		t.Run(name, func(t *testing.T) {
			addr, _ := webServer(t, true)
			c, target := tc.net.checker(t, addr)
			check(t, c, target, tc.want, tc.detail)
		})
	}
}

// Whoever runs the server decides what its certificate says.
func TestCertName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.com": "example.com", "*.example.com": "example.com",
		"a\tb.example": "", "a.example\nadaptive-route: no longer redirecting": "", "": "",
	} {
		got := certName(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{DNSNames: []string{in}}}})
		if got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestServerHangsUp(t *testing.T) {
	addr := rawServer(t, func(c net.Conn) {
		_, _ = io.ReadAtLeast(c, make([]byte, 1), 1)
		reset(c)
	})
	c, target := (&network{}).checker(t, addr)
	target.Port, c.Pause = 80, 5*time.Millisecond
	check(t, c, target, Unknown, "the server hung up")
}

func TestHandshake(t *testing.T) {
	silent := rawServer(t, func(net.Conn) {})
	resets := rawServer(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		reset(c)
	})
	closes := rawServer(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		c.Close()
	})
	refuses := rawServer(t, func(c net.Conn) {
		_ = tls.Server(c, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return nil, errors.New("no such site")
		}}).Handshake()
	})
	for name, tc := range map[string]struct {
		server string
		net    *network
		want   Verdict
		detail string
	}{
		"unanswered":                           {silent, &network{}, NoAnswer, "the TLS handshake got stuck"},
		"unanswered, and the internet is gone": {silent, &network{dialsOK: 1}, Unknown, "not accepted either"},
		"reset":                                {resets, &network{}, Reset, "reset in answer"},
		"closed":                               {closes, &network{}, Unknown, "connection closed"},
		"refused by the server":                {refuses, &network{}, Unknown, "TLS: internal error"},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "reset" && runtime.GOOS == "windows" {
				t.Skip("Windows has an error of its own for it")
			}
			c, target := tc.net.checker(t, tc.server)
			check(t, c, target, tc.want, tc.detail)
		})
	}
}

func TestNoConnect(t *testing.T) {
	n := &network{}
	c, target := n.checker(t, "127.0.0.1:1")
	n.dials.Store(1)
	n.dialsOK = 1
	check(t, c, target, NoConnect, "no answer to the attempt to connect")

	// A refusal is an answer: the address is there, and nobody blocks it.
	c.dial = func(context.Context, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	check(t, c, target, Unknown, "connecting: connection refused")
}

func TestStopped(t *testing.T) {
	silent := rawServer(t, func(net.Conn) {})
	web, _ := webServer(t, true)
	for name, tc := range map[string]struct {
		server string
		net    *network
	}{
		"while connecting":          {silent, &network{dialsOK: -1}},
		"during the handshake":      {silent, &network{}},
		"while watching the freeze": {web, &network{freezeAt: 25}},
	} {
		t.Run(name, func(t *testing.T) {
			c, target := tc.net.checker(t, tc.server)
			c.Connect, c.Answer, c.Quiet = time.Minute, time.Minute, time.Minute
			if tc.net.dialsOK < 0 {
				c.dial = func(ctx context.Context, _ string) (net.Conn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if r := c.Check(ctx, target); r.Verdict != Unknown || r.Took > 5*time.Second {
				t.Fatalf("got %q (%s) after %v, want no opinion at once", r.Verdict, r.Detail, r.Took)
			}
		})
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out")
}
