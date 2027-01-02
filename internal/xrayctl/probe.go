package xrayctl

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// ProbeOptions configures one logical health check, which may try
// several URLs and retry each -- so one rate-limited/flaky endpoint or
// one sub-second blip doesn't by itself read as "primary is down".
type ProbeOptions struct {
	Proxy *url.URL // Local SOCKS5 or HTTP proxy. Never probe directly.
	URL   string   // primary health-check target, e.g. https://www.gstatic.com/generate_204

	// FallbackURLs are asked in order, each when the one before it has failed
	// or is taking its time (see Probe) -- insurance against one target being
	// the thing that's actually down or throttled, independent of the tunnel.
	FallbackURLs []string

	// Retries is how many extra attempts to make against the *same* URL
	// after its first failure, waiting RetryDelay between them, before
	// moving on to the next URL (or giving up). 0 -> a single attempt.
	Retries    int
	RetryDelay time.Duration

	Timeout time.Duration // per-attempt timeout
}

// Probe reports whether at least one configured URL answered a non-error
// HTTP GET through Proxy, within Retries+1
// attempts each. This is the only supported health check: a bare ICMP
// ping or a raw TCP connect to the VLESS server wouldn't prove the
// VLESS/TLS/auth path actually works, and ICMP is often filtered
// independently of tunnel health.
//
// A URL that hangs must not use up the time of the others. Asked strictly one
// after the other, they did: on 2026-12-27 the way from one server to Google
// was congested, the first URL is Google's, and three routers left that server
// for their backups every few minutes, while the second URL answered through it
// in 0.1 s. So the next one is asked as soon as the one before it has failed or
// has had its share of opts.Timeout, and then the first good answer counts,
// whoever gives it.
func Probe(ctx context.Context, opts ProbeOptions) error {
	urls := make([]string, 0, 1+len(opts.FallbackURLs))
	if opts.URL != "" {
		urls = append(urls, opts.URL)
	}
	urls = append(urls, opts.FallbackURLs...)
	if len(urls) == 0 {
		return fmt.Errorf("no probe URL configured")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // whatever is still waiting for its answer
	var (
		share    = opts.Timeout / time.Duration(len(urls)+1)
		overdue  <-chan time.Time
		waiting  int
		answered = make(chan error, len(urls))
	)
	ask := func() {
		u := urls[0]
		urls, overdue = urls[1:], nil
		waiting++
		go func() {
			answered <- probeWithRetries(ctx, opts.Proxy, u, opts.Timeout, opts.Retries, opts.RetryDelay)
		}()
		if len(urls) > 0 && share > 0 {
			overdue = time.After(share)
		}
	}
	ask()
	for {
		select {
		case err := <-answered:
			waiting--
			switch {
			case err == nil:
				return nil
			case len(urls) > 0:
				ask()
			case waiting == 0:
				return err
			}
		case <-overdue:
			ask()
		}
	}
}

// probeWithRetries attempts one URL up to retries+1 times, waiting
// retryDelay between attempts.
func probeWithRetries(ctx context.Context, proxy *url.URL, target string, timeout time.Duration, retries int, retryDelay time.Duration) error {
	var err error
	for attempt := 0; ; attempt++ {
		if err = probeOnce(ctx, proxy, target, timeout); err == nil {
			return nil
		}
		if attempt >= retries {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retryDelay):
		}
	}
}

// probeIdleConnTimeout bounds how long a probeOnce call's own idle
// keep-alive connection can outlive that call on its own, in case
// CloseIdleConnections below doesn't run (a panic unwinding past it,
// say) -- belt and suspenders, not the primary fix.
const probeIdleConnTimeout = 10 * time.Second

// probeOnce performs a single HTTP GET through the requested proxy and reports whether it got back a non-error response.
//
// FAIL-03: a fresh http.Transport used to be created here on every call
// with no IdleConnTimeout set (the zero value means "never expires") and
// nothing ever calling CloseIdleConnections -- if the health-check
// server kept the connection alive, each probe could leak one persistent
// connection plus its own goroutine that would never close itself. At a
// several-second probe interval over months of uptime, a real slow
// leak. Fixed by explicitly closing this Transport's idle connections
// before returning: this Client is never reused for a second request
// (one GET per call), so anything still idle at that point is
// definitely done being useful.
//
// Nor may a connection that has not got that far outlive the call. A Transport
// goes on with a dial that nobody waits for any more, and a TLS handshake that
// hangs has no end. The context it hands to DialContext does not end with the
// request, so dialSOCKS5 gets one that ends with this call.
func probeOnce(ctx context.Context, proxy *url.URL, target string, timeout time.Duration) error {
	call, end := context.WithCancel(context.Background())
	defer end()
	if proxy == nil || proxy.Host == "" {
		return fmt.Errorf("missing tunnel proxy")
	}
	tr := &http.Transport{IdleConnTimeout: probeIdleConnTimeout, TLSHandshakeTimeout: timeout}
	switch proxy.Scheme {
	case "http":
		tr.Proxy = http.ProxyURL(proxy)
		tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(call, network, addr)
			if err == nil {
				// Also interrupt a stalled CONNECT when another target wins.
				context.AfterFunc(call, func() { _ = conn.Close() })
			}
			return conn, err
		}
	case "socks5h":
		tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("splitting dial address %q: %w", addr, err)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, fmt.Errorf("invalid port in dial address %q: %w", addr, err)
			}
			return dialSOCKS5(call, proxy.Host, host, port)
		}
	default:
		return fmt.Errorf("unsupported tunnel proxy scheme %q", proxy.Scheme)
	}
	client := &http.Client{Timeout: timeout, Transport: tr}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("building probe request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("probe request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= 400 {
		return fmt.Errorf("probe returned status %s", resp.Status)
	}
	return nil
}

// dialSOCKS5 performs a minimal SOCKS5 CONNECT handshake (RFC 1928) with
// no authentication, then returns a connection to targetHost:targetPort
// tunneled through the SOCKS5 proxy at proxyAddr. The end of ctx closes the
// connection, during the handshake and at any time after it. This project has no
// third-party dependencies, so it implements just enough of SOCKS5 to
// reach Xray's local SOCKS5 inbound -- not a general-purpose client.
func dialSOCKS5(ctx context.Context, proxyAddr, targetHost string, targetPort int) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connecting to SOCKS5 proxy %s: %w", proxyAddr, err)
	}
	context.AfterFunc(ctx, func() { conn.Close() })

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil { // VER=5, 1 method, no-auth
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	greetReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, greetReply); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 greeting reply: %w", err)
	}
	if greetReply[0] != 0x05 || greetReply[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 proxy rejected no-auth (method %d)", greetReply[1])
	}

	if len(targetHost) > 255 {
		conn.Close()
		return nil, fmt.Errorf("target host name too long for SOCKS5: %q", targetHost)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(targetHost))}
	req = append(req, targetHost...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(targetPort))
	req = append(req, portBytes...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect request: %w", err)
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect reply: %w", err)
	}
	if header[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed, reply code %d", header[1])
	}
	var addrLen int
	switch header[3] {
	case 0x01: // IPv4
		addrLen = 4
	case 0x03: // domain name, next byte is its length
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenByte); err != nil {
			conn.Close()
			return nil, fmt.Errorf("SOCKS5 connect reply domain length: %w", err)
		}
		addrLen = int(lenByte[0])
	case 0x04: // IPv6
		addrLen = 16
	default:
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect reply: unknown address type %d", header[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen+2)); err != nil { // bound address + port
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect reply address: %w", err)
	}

	return conn, nil
}
