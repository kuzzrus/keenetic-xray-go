package xrayctl

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSOCKS5Server is a minimal SOCKS5 CONNECT-only server for testing
// Probe/dialSOCKS5 without a real xray binary: it accepts the standard
// no-auth handshake, then dials the requested domain:port itself and
// splices the two connections together.
func fakeSOCKS5Server(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go handleFakeSOCKS5Conn(conn)
		}
	}()

	return ln.Addr().String()
}

func handleFakeSOCKS5Conn(conn net.Conn) {
	defer conn.Close()

	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return
	}
	nMethods := int(greeting[1])
	if _, err := io.CopyN(io.Discard, conn, int64(nMethods)); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil { // no-auth selected
		return
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	var host string
	switch header[3] {
	case 0x03: // domain name
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenByte); err != nil {
			return
		}
		domain := make([]byte, lenByte[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)

	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // general failure
		return
	}
	defer target.Close()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil { // success
		return
	}

	done := make(chan struct{}, 2)
	go func() { io.Copy(target, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, target); done <- struct{}{} }()
	<-done
}

func TestProbe_HTTPProxy(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "http://probe.invalid/health" {
			t.Errorf("unexpected request: %s", r.URL)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	opts := ProbeOptions{Proxy: u, URL: "http://probe.invalid/health", Timeout: 2 * time.Second}
	if err := Probe(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	opts.URL = proxy.URL // reachable directly, forbidden without a proxy
	opts.Proxy = nil
	if err := Probe(t.Context(), opts); err == nil {
		t.Fatal("probe went direct")
	}
}

func TestProbe_HTTPConnectCancelled(t *testing.T) {
	started := make(chan struct{}, 1)
	closed := make(chan struct{}, 1)
	stop := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "probe.invalid:443" {
			t.Errorf("unexpected request: %s %s", r.Method, r.Host)
		}
		started <- struct{}{}
		select {
		case <-r.Context().Done():
			closed <- struct{}{}
		case <-stop:
		}
	}))
	defer proxy.Close()
	defer close(stop)
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Probe(ctx, ProbeOptions{Proxy: u, URL: "https://probe.invalid/", Timeout: 10 * time.Second})
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing CONNECT")
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancelled probe succeeded")
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("stalled CONNECT outlived probe")
	}
}

func TestProbe_Success(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}

	err := Probe(context.Background(), ProbeOptions{
		Proxy:   socksAddr,
		URL:     backend.URL,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
}

func TestProbe_UpstreamError(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer backend.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}

	err := Probe(context.Background(), ProbeOptions{
		Proxy:   socksAddr,
		URL:     backend.URL,
		Timeout: 2 * time.Second,
	})
	if err == nil {
		t.Error("expected error for 500 status")
	}
}

func TestProbe_RetriesBeforeSucceeding(t *testing.T) {
	var hits int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		if n < 3 { // fail the first 2 attempts, succeed the 3rd
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}
	err := Probe(context.Background(), ProbeOptions{
		Proxy:      socksAddr,
		URL:        backend.URL,
		Retries:    2,
		RetryDelay: 10 * time.Millisecond,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Errorf("backend was hit %d times, want 3 (2 failures + 1 success)", got)
	}
}

func TestProbe_ExhaustsRetriesThenFails(t *testing.T) {
	var hits int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer backend.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}
	err := Probe(context.Background(), ProbeOptions{
		Proxy:      socksAddr,
		URL:        backend.URL,
		Retries:    2,
		RetryDelay: 10 * time.Millisecond,
		Timeout:    2 * time.Second,
	})
	if err == nil {
		t.Fatal("expected an error once all attempts fail")
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Errorf("backend was hit %d times, want 3 (1 + 2 retries)", got)
	}
}

func TestProbe_FallsBackToSecondURL(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer good.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}
	err := Probe(context.Background(), ProbeOptions{
		Proxy:        socksAddr,
		URL:          bad.URL,
		FallbackURLs: []string{good.URL},
		Timeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Probe: %v, want the fallback URL to save it", err)
	}
}

// hangingServer accepts connections and never says a word, not even in a TLS
// handshake. The channel gets a value for every connection that is closed again.
func hangingServer(t *testing.T) (addr string, closed <-chan bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	gone := make(chan bool, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, conn)
				conn.Close()
				gone <- true
			}()
		}
	}()
	return ln.Addr().String(), gone
}

// One server's way to the first URL was congested, and three routers left that
// server although the second URL answered through it at once: a check had as
// much time in all as the first URL alone was given.
func TestProbe_HangingURLLeavesTimeForTheNext(t *testing.T) {
	t.Parallel()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer good.Close()
	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}

	for _, scheme := range []string{"http", "https"} {
		addr, closed := hangingServer(t)
		const timeout = 2400 * time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), timeout) // as internal/failover does
		start := time.Now()
		err := Probe(ctx, ProbeOptions{
			Proxy: socksAddr, URL: scheme + "://" + addr, FallbackURLs: []string{good.URL},
			Retries: 1, RetryDelay: 100 * time.Millisecond, Timeout: timeout,
		})
		took := time.Since(start)
		cancel()
		if err != nil || took > timeout*3/4 {
			t.Errorf("%s: %v after %v, want the second URL to have answered by then", scheme, err, took)
		}
		// Nobody waits for the first one any more, so its connection has to go.
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the connection to the hanging server is still there", scheme)
		}
	}
}

func TestProbe_AsksTheNextURLOnlyWhenItHasTo(t *testing.T) {
	t.Parallel()
	const timeout = 2400 * time.Millisecond // so the second URL is asked after 800 ms
	var delay atomic.Int64
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Duration(delay.Load()))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer first.Close()
	var asked atomic.Int64
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		<-r.Context().Done()
	}))
	defer second.Close()
	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}

	for _, c := range []struct {
		delay time.Duration
		want  int64
	}{{0, 0}, {1400 * time.Millisecond, 1}} { // slow, and still the first to answer
		delay.Store(int64(c.delay))
		err := Probe(context.Background(), ProbeOptions{
			Proxy: socksAddr, URL: first.URL, FallbackURLs: []string{second.URL}, Timeout: timeout,
		})
		if err != nil || asked.Load() != c.want {
			t.Errorf("first URL answers after %v: %v, and the second was asked %d times, want %d", c.delay, err, asked.Load(), c.want)
		}
	}
}

func TestProbe_AllURLsHang(t *testing.T) {
	t.Parallel()
	a, _ := hangingServer(t)
	b, _ := hangingServer(t)
	start := time.Now()
	err := Probe(context.Background(), ProbeOptions{
		Proxy: &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}, URL: "http://" + a, FallbackURLs: []string{"https://" + b}, Timeout: 600 * time.Millisecond,
	})
	// The second has its full timeout as well, from 200 ms on.
	if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took < 600*time.Millisecond || took > 3*time.Second {
		t.Errorf("%v after %v, want a timeout after 800 ms", err, took)
	}
}

func TestProbe_AllURLsFail(t *testing.T) {
	bad1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad1.Close()
	bad2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad2.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}
	err := Probe(context.Background(), ProbeOptions{
		Proxy:        socksAddr,
		URL:          bad1.URL,
		FallbackURLs: []string{bad2.URL},
		Timeout:      2 * time.Second,
	})
	if err == nil {
		t.Fatal("expected an error when every URL fails")
	}
}

// TestProbe_OuterContextBoundsTotalTime is the regression test for a
// real incident: Probe's own Retries/RetryDelay/FallbackURLs/Timeout can
// add up to several times a single Timeout, and Probe has no ceiling of
// its own on the *sum* of every attempt across every URL -- a caller
// that wants "try hard, but never take dramatically longer than a
// single ordinary check" (internal/failover's Daemon.Run, whose one
// goroutine also services heartbeats and forced switches between ticks)
// must wrap ctx itself. This proves that wrap actually works: a short
// outer deadline cuts the whole call short even though the configured
// retry/fallback budget alone would run much longer.
func TestProbe_OuterContextBoundsTotalTime(t *testing.T) {
	var hits int32
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	alsoFailing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer alsoFailing.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := Probe(ctx, ProbeOptions{
		Proxy:        socksAddr,
		URL:          failing.URL,
		FallbackURLs: []string{alsoFailing.URL},
		Retries:      5,
		RetryDelay:   500 * time.Millisecond, // retries alone: 2.5s+
		Timeout:      2 * time.Second,        // *2 URLs, up to ~12s+ if unbounded
	})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error -- every attempt fails")
	}
	if elapsed > 2*time.Second {
		t.Errorf("Probe took %v, want it bounded by the outer context's ~150ms deadline, not by Retries*RetryDelay*len(URLs)", elapsed)
	}
	if atomic.LoadInt32(&hits) == 0 {
		t.Error("expected at least one attempt before the deadline cut it off")
	}
}

func TestProbe_NoSOCKSServer(t *testing.T) {
	err := Probe(context.Background(), ProbeOptions{
		Proxy:   &url.URL{Scheme: "socks5h", Host: "127.0.0.1:1"}, // nothing listens on tcpmux here
		URL:     "https://example.invalid/",
		Timeout: 500 * time.Millisecond,
	})
	if err == nil {
		t.Error("expected error when SOCKS5 proxy is unreachable")
	}
}

// TestProbeOnce_ClosesIdleConnections is FAIL-03's regression test:
// probeOnce used to build a fresh http.Transport on every call with no
// IdleConnTimeout set (the zero value means "never expires") and
// nothing ever calling CloseIdleConnections -- if the health-check
// server kept the connection alive (Go's own net/http server does, by
// default, exactly like a real health-check endpoint might), each call
// could leak one persistent connection plus its own goroutine that
// would never close itself on its own. Tracks the backend's own live
// connection count via http.Server.ConnState: after several probeOnce
// calls against a keep-alive backend, none should still be open.
func TestProbeOnce_ClosesIdleConnections(t *testing.T) {
	var active atomic.Int64
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	backend.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			active.Add(1)
		case http.StateClosed, http.StateHijacked:
			active.Add(-1)
		}
	}
	backend.Start()
	defer backend.Close()

	socksAddr := &url.URL{Scheme: "socks5h", Host: fakeSOCKS5Server(t)}

	for i := 0; i < 5; i++ {
		if err := probeOnce(context.Background(), socksAddr, backend.URL, 2*time.Second); err != nil {
			t.Fatalf("probeOnce #%d: %v", i, err)
		}
	}

	// CloseIdleConnections acts synchronously on the Transport's own
	// pool, but the resulting TCP close is a real network operation the
	// backend only observes asynchronously -- poll briefly instead of
	// asserting immediately.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if active.Load() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("active backend connections = %d after 5 probeOnce calls, want 0 (idle connections not closed)", active.Load())
}
