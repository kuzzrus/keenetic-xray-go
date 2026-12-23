package config

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// trafficShape is one kind of server a profile can point at: how the profile
// says it, and the VLESS inbound a real server would have for it.
type trafficShape struct {
	name string
	// profile fills in the transport half of the client profile. Address, port
	// and UUID are the harness's.
	profile func(e *trafficEnv, p *Profile)
	// stream is the server inbound's streamSettings.
	stream func(e *trafficEnv) map[string]any
	// encrypted turns VLESS encryption on: the server gets one half of a key
	// pair, the profile the other.
	encrypted bool
}

// trafficEnv is what the shapes share: a test CA, a REALITY key pair, the
// things on both ends of the tunnel.
type trafficEnv struct {
	dir                      string
	caPEM, certFile, keyFile string
	pool                     *x509.CertPool
	cert                     tls.Certificate
	realityPriv, realityPub  string
	encPriv, encPub          string
	dest                     string // REALITY's target
	httpsOrigin, httpOrigin  string
	udpEcho                  string
	serverPort               int // of the shape being tested
	clientBin, serverBin     string
	superlite                bool
	runner                   []string
	bulk                     int
}

const (
	trafficUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
	trafficHost = "cdn.example.com"
	realityHost = "www.example.com"
)

func trafficShapes() []trafficShape {
	// By name, where every other shape has an address: a server with a
	// certificate usually is one, and a core has to look it up itself.
	tlsProfile := func(p *Profile) {
		p.Address = "localhost"
		p.Security, p.SNI, p.Fingerprint = "tls", trafficHost, "chrome"
	}
	realityProfile := func(e *trafficEnv, p *Profile) {
		p.Security, p.PublicKey, p.ShortID, p.SNI, p.Fingerprint = "reality", e.realityPub, "abcd1234", realityHost, "chrome"
	}
	tlsServer := func(e *trafficEnv, network string, alpn ...string) map[string]any {
		s := map[string]any{"certificates": []any{map[string]any{"certificateFile": e.certFile, "keyFile": e.keyFile}}}
		if len(alpn) > 0 {
			s["alpn"] = alpn
		}
		return map[string]any{"network": network, "security": "tls", "tlsSettings": s}
	}
	realityServer := func(e *trafficEnv, network string) map[string]any {
		return map[string]any{"network": network, "security": "reality", "realitySettings": map[string]any{
			"dest": e.dest, "serverNames": []string{realityHost}, "privateKey": e.realityPriv, "shortIds": []string{"abcd1234"}}}
	}
	with := func(m map[string]any, k string, v map[string]any) map[string]any { m[k] = v; return m }
	xhttp := func(mode string, more func(e *trafficEnv, p *Profile)) func(e *trafficEnv, p *Profile) {
		return func(e *trafficEnv, p *Profile) {
			p.Network, p.Path, p.Mode = "xhttp", "/x", mode
			more(e, p)
		}
	}
	xhttpTLS := func(mode string, alpn ...string) trafficShape {
		return trafficShape{
			profile: xhttp(mode, func(_ *trafficEnv, p *Profile) { tlsProfile(p); p.Host, p.ALPN = trafficHost, alpn }),
			stream: func(e *trafficEnv) map[string]any {
				return with(tlsServer(e, "xhttp", append([]string{}, alpn...)...), "xhttpSettings", map[string]any{"path": "/x"})
			},
		}
	}
	xhttpReality := func(mode string) trafficShape {
		return trafficShape{
			profile: xhttp(mode, realityProfile),
			stream: func(e *trafficEnv) map[string]any {
				return with(realityServer(e, "xhttp"), "xhttpSettings", map[string]any{"path": "/x"})
			},
		}
	}
	named := func(n string, s trafficShape) trafficShape { s.name = n; return s }

	// What share links of the common panels carry in `extra`.
	const panelExtra = `{"xPaddingBytes":"100-1000","noGRPCHeader":false,"scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":30,` +
		`"xmux":{"maxConcurrency":"16-32","maxConnections":0,"cMaxReuseTimes":0,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":0}}`
	panel := xhttpReality("auto")
	plainPanel := panel.profile
	panel.profile = func(e *trafficEnv, p *Profile) { plainPanel(e, p); p.XHTTPExtra = json.RawMessage(panelExtra) }

	split := xhttpTLS("stream-up", "h2")
	plainSplit := split.profile
	split.profile = func(e *trafficEnv, p *Profile) {
		plainSplit(e, p)
		p.XHTTPExtra = json.RawMessage(fmt.Sprintf(`{"downloadSettings":{"address":"localhost","port":%d,"network":"xhttp","security":"tls",`+
			`"tlsSettings":{"serverName":%q,"alpn":["h2"]},"xhttpSettings":{"path":"/x"}}}`, e.serverPort, trafficHost))
	}

	return []trafficShape{
		{name: "tcp-none",
			profile: func(_ *trafficEnv, p *Profile) {},
			stream:  func(*trafficEnv) map[string]any { return map[string]any{"network": "tcp", "security": "none"} }},
		{name: "tcp-http-header",
			profile: func(_ *trafficEnv, p *Profile) { p.HeaderType = "http" },
			stream: func(*trafficEnv) map[string]any {
				return map[string]any{"network": "tcp", "security": "none", "tcpSettings": map[string]any{"header": map[string]any{"type": "http"}}}
			}},
		{name: "tcp-encryption", encrypted: true,
			profile: func(_ *trafficEnv, p *Profile) {},
			stream:  func(*trafficEnv) map[string]any { return map[string]any{"network": "tcp", "security": "none"} }},
		{name: "tcp-tls",
			profile: func(_ *trafficEnv, p *Profile) { tlsProfile(p); p.ALPN = []string{"h2", "http/1.1"} },
			stream:  func(e *trafficEnv) map[string]any { return tlsServer(e, "tcp", "h2", "http/1.1") }},
		{name: "tcp-tls-vision",
			profile: func(_ *trafficEnv, p *Profile) { tlsProfile(p); p.Flow = "xtls-rprx-vision" },
			stream:  func(e *trafficEnv) map[string]any { return tlsServer(e, "tcp") }},
		{name: "tcp-reality",
			profile: func(e *trafficEnv, p *Profile) { realityProfile(e, p) },
			stream:  func(e *trafficEnv) map[string]any { return realityServer(e, "tcp") }},
		{name: "tcp-reality-vision",
			profile: func(e *trafficEnv, p *Profile) { realityProfile(e, p); p.Flow = "xtls-rprx-vision" },
			stream:  func(e *trafficEnv) map[string]any { return realityServer(e, "tcp") }},
		{name: "ws-none",
			profile: func(_ *trafficEnv, p *Profile) { p.Network, p.Path = "ws", "/ws" },
			stream: func(*trafficEnv) map[string]any {
				return map[string]any{"network": "ws", "security": "none", "wsSettings": map[string]any{"path": "/ws"}}
			}},
		{name: "ws-tls",
			profile: func(_ *trafficEnv, p *Profile) {
				tlsProfile(p)
				p.Network, p.Path, p.Host = "ws", "/ws?ed=2048", trafficHost
			},
			stream: func(e *trafficEnv) map[string]any {
				return with(tlsServer(e, "ws"), "wsSettings", map[string]any{"path": "/ws"})
			}},
		{name: "grpc-tls",
			profile: func(_ *trafficEnv, p *Profile) { tlsProfile(p); p.Network, p.ServiceName = "grpc", "grpcsvc" },
			stream: func(e *trafficEnv) map[string]any {
				return with(tlsServer(e, "grpc", "h2"), "grpcSettings", map[string]any{"serviceName": "grpcsvc"})
			}},
		{name: "grpc-reality",
			profile: func(e *trafficEnv, p *Profile) { realityProfile(e, p); p.Network, p.ServiceName = "grpc", "grpcsvc" },
			stream: func(e *trafficEnv) map[string]any {
				return with(realityServer(e, "grpc"), "grpcSettings", map[string]any{"serviceName": "grpcsvc"})
			}},
		{name: "xhttp-none",
			profile: xhttp("auto", func(*trafficEnv, *Profile) {}),
			stream: func(*trafficEnv) map[string]any {
				return map[string]any{"network": "xhttp", "security": "none", "xhttpSettings": map[string]any{"path": "/x"}}
			}},
		named("xhttp-tls-auto", xhttpTLS("auto", "h2", "http/1.1")),
		named("xhttp-tls-packet-up", xhttpTLS("packet-up", "h2")),
		named("xhttp-tls-stream-up", xhttpTLS("stream-up", "h2")),
		named("xhttp-tls-stream-one", xhttpTLS("stream-one", "h2")),
		named("xhttp-tls-http11", xhttpTLS("packet-up", "http/1.1")),
		named("xhttp-tls-h3", xhttpTLS("packet-up", "h3")),
		named("xhttp-tls-split-download", split),
		named("xhttp-reality-auto", xhttpReality("auto")),
		named("xhttp-reality-packet-up", xhttpReality("packet-up")),
		named("xhttp-reality-stream-up", xhttpReality("stream-up")),
		named("xhttp-reality-panel-extra", panel),
	}
}

// TestGeneratedConfigsCarryTraffic is the other half of
// TestGeneratedConfigsPassCoreTest: `run -test` proves that a core builds the
// instance, not that anything gets through it -- and a cut-down core can load a
// config and still miss the code a transport reaches later. For every shape it
// starts a server on the loopback, starts the core under test with the config
// GenerateXrayConfig writes for the matching profile, and moves data both ways
// through its socks and http inbounds, TCP and UDP.
//
// Skipped unless KEENETIC_XRAY_CORE_BIN (the core under test) and
// KEENETIC_XRAY_SERVER_BIN (a full core for the other end, of any version: that
// is also how a new core is checked against older servers) are set.
// KEENETIC_XRAY_CORE_FLAVOR=superlite: the shapes that build has no code for
// must be refused instead. KEENETIC_XRAY_CORE_RUNNER prefixes the client's
// command (QEMU); KEENETIC_XRAY_TRAFFIC_KB is the size of the big transfers,
// 4096 by default.
func TestGeneratedConfigsCarryTraffic(t *testing.T) {
	e := newTrafficEnv(t)
	for _, s := range trafficShapes() {
		t.Run(s.name, func(t *testing.T) { e.run(t, s) })
	}
}

func (e *trafficEnv) run(t *testing.T, s trafficShape) {
	e.serverPort = freePort(t)
	socks, httpPort := freePort(t), freePort(t)

	p := Profile{Remark: s.name, UUID: trafficUUID, Address: "127.0.0.1", Port: e.serverPort, Encryption: "none", Network: "tcp", Security: "none"}
	s.profile(e, &p)
	client := map[string]any{"id": trafficUUID}
	if p.Flow != "" {
		client["flow"] = p.Flow
	}
	decryption := "none"
	if s.encrypted {
		p.Encryption, decryption = "mlkem768x25519plus.native.0rtt."+e.encPub, "mlkem768x25519plus.native.600s."+e.encPriv
	}

	serverConf := mustJSON(t, map[string]any{
		"log": map[string]any{"loglevel": "info", "access": "none"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": e.serverPort, "protocol": "vless",
			"settings":       map[string]any{"clients": []any{client}, "decryption": decryption},
			"streamSettings": s.stream(e),
		}},
		// a server refuses loopback targets unless told otherwise
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}},
	})
	clientConf, err := GenerateXrayConfig(XrayConfigOptions{SOCKSPort: socks, HTTPPort: httpPort, Outbound: p, AccessLog: true})
	if err != nil {
		t.Fatal(err)
	}
	clientConf = e.trustTestCA(t, clientConf)

	if lacks := p.SuperliteLacks(); e.superlite && lacks != "" {
		cl := e.start(t, "client", e.runner, e.clientBin, clientConf)
		select {
		case <-cl.done:
			if !strings.Contains(cl.tail(), "Failed to start") {
				t.Errorf("this core has no %s, but it did not refuse the config, it broke on it:\n%s", lacks, cl.tail())
			}
		case <-time.After(20 * time.Second):
			t.Errorf("this core has no %s, but it is running with it:\n%s", lacks, cl.tail())
		}
		return
	}

	server := e.start(t, "server", nil, e.serverBin, serverConf)
	if onlyH3(p.ALPN) {
		time.Sleep(time.Second) // nothing to dial on UDP
	} else {
		server.waitPort(t, e.serverPort)
	}
	cl := e.start(t, "client", e.runner, e.clientBin, clientConf)
	cl.waitPort(t, socks)
	cl.waitPort(t, httpPort)
	defer func() {
		if t.Failed() {
			t.Logf("client config:\n%s\nclient log:\n%s\nserver config:\n%s\nserver log:\n%s", clientConf, cl.tail(), serverConf, server.tail())
		}
	}()

	viaSOCKS := e.httpClient("socks5", socks)
	defer viaSOCKS.CloseIdleConnections()
	e.download(t, "https down", viaSOCKS, e.httpsOrigin, e.bulk)
	e.upload(t, "https up", viaSOCKS, e.httpsOrigin, e.bulk)
	e.download(t, "http down", viaSOCKS, e.httpOrigin, e.bulk/4)
	e.upload(t, "http up", viaSOCKS, e.httpOrigin, e.bulk/4)

	var wg sync.WaitGroup
	for range 16 { // several connections at once share a transport connection on most shapes
		wg.Go(func() { e.download(t, "parallel", viaSOCKS, e.httpsOrigin, 64<<10) })
	}
	wg.Wait()

	viaHTTP := e.httpClient("http", httpPort)
	defer viaHTTP.CloseIdleConnections()
	e.download(t, "through the http inbound", viaHTTP, e.httpsOrigin, 64<<10)

	if err := udpThroughSOCKS(socks, e.udpEcho); err != nil {
		t.Errorf("udp: %v", err)
	}
}

// trustTestCA is the one thing the harness adds to the generated config: xray
// checks servers against the root certificates built into it, not the system's.
func (e *trafficEnv) trustTestCA(t *testing.T, conf []byte) []byte {
	t.Helper()
	var root any
	if err := json.Unmarshal(conf, &root); err != nil {
		t.Fatal(err)
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for k, x := range v {
				if s, ok := x.(map[string]any); ok && k == "tlsSettings" {
					s["certificates"] = []any{map[string]any{"usage": "verify", "certificate": strings.Split(strings.TrimSpace(e.caPEM), "\n")}}
				}
				walk(x)
			}
		}
	}
	walk(root)
	return mustJSON(t, root)
}

func (e *trafficEnv) httpClient(scheme string, port int) *http.Client {
	return &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: scheme, Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}),
		TLSClientConfig:   &tls.Config{RootCAs: e.pool},
		DisableKeepAlives: true, // a proxied connection per request
	}}
}

func (e *trafficEnv) download(t *testing.T, what string, c *http.Client, origin string, size int) {
	resp, err := c.Get(origin + "/down?n=" + strconv.Itoa(size))
	if err != nil {
		t.Errorf("%s: %v", what, err)
		return
	}
	defer resp.Body.Close()
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	if err != nil || n != int64(size) || hex.EncodeToString(h.Sum(nil)) != patternSum(size) {
		t.Errorf("%s: got %d of %d bytes, same content %v, err %v", what, n, size, hex.EncodeToString(h.Sum(nil)) == patternSum(size), err)
	}
}

func (e *trafficEnv) upload(t *testing.T, what string, c *http.Client, origin string, size int) {
	resp, err := c.Post(origin+"/up", "application/octet-stream", io.LimitReader(&pattern{}, int64(size)))
	if err != nil {
		t.Errorf("%s: %v", what, err)
		return
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if want := patternSum(size); string(got) != want {
		t.Errorf("%s: the origin got something else than the %d bytes sent (%q)", what, size, got)
	}
}

// pattern is an endless, position-dependent byte stream.
type pattern struct{ off uint64 }

func (p *pattern) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte(p.off ^ p.off>>8 ^ p.off>>16)
		p.off++
	}
	return len(b), nil
}

var patternSums sync.Map

func patternSum(size int) string {
	if v, ok := patternSums.Load(size); ok {
		return v.(string)
	}
	h := sha256.New()
	_, _ = io.CopyN(h, &pattern{}, int64(size))
	s := hex.EncodeToString(h.Sum(nil))
	patternSums.Store(size, s)
	return s
}

func newTrafficEnv(t *testing.T) *trafficEnv {
	t.Helper()
	e := &trafficEnv{clientBin: os.Getenv("KEENETIC_XRAY_CORE_BIN"), serverBin: os.Getenv("KEENETIC_XRAY_SERVER_BIN"), bulk: 4 << 20,
		runner: strings.Fields(os.Getenv("KEENETIC_XRAY_CORE_RUNNER")), dir: t.TempDir()}
	if e.clientBin == "" || e.serverBin == "" {
		t.Skip("KEENETIC_XRAY_CORE_BIN and KEENETIC_XRAY_SERVER_BIN not set: this moves real traffic through a real xray binary")
	}
	if kb, err := strconv.Atoi(os.Getenv("KEENETIC_XRAY_TRAFFIC_KB")); err == nil && kb > 0 {
		e.bulk = kb << 10
	}
	e.superlite = coreUnderTestIsSuperlite(t)
	e.makeCerts(t)
	e.realityPriv, e.realityPub = x25519Pair(t)
	e.encPriv, e.encPub = x25519Pair(t)

	mux := http.NewServeMux()
	mux.HandleFunc("/down", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		_, _ = io.CopyN(w, &pattern{}, n)
	})
	mux.HandleFunc("/up", func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		_, _ = io.Copy(h, r.Body)
		_, _ = io.WriteString(w, hex.EncodeToString(h.Sum(nil)))
	})
	secure := httptest.NewUnstartedServer(mux)
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{e.cert}}
	secure.StartTLS()
	t.Cleanup(secure.Close)
	plain := httptest.NewServer(mux)
	t.Cleanup(plain.Close)
	e.httpsOrigin, e.httpOrigin = secure.URL, plain.URL

	// REALITY borrows the handshake of a real TLS 1.3 site. One that offers
	// X25519 alone is the plainest there is.
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.TLS = &tls.Config{Certificates: []tls.Certificate{e.cert}, NextProtos: []string{"h2", "http/1.1"}, CurvePreferences: []tls.CurveID{tls.X25519}}
	target.EnableHTTP2 = true
	target.StartTLS()
	t.Cleanup(target.Close)
	e.dest = target.Listener.Addr().String()

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(b[:n], from)
		}
	}()
	e.udpEcho = udp.LocalAddr().String()
	return e
}

func x25519Pair(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Bytes()), base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
}

// makeCerts writes a throwaway CA and a server certificate it signed.
func (e *trafficEnv) makeCerts(t *testing.T) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "keenetic-xray test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: trafficHost},
		DNSNames: []string{trafficHost, realityHost}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	e.caPEM, e.certFile, e.keyFile = string(caPEM), filepath.Join(e.dir, "cert.pem"), filepath.Join(e.dir, "key.pem")
	for f, b := range map[string][]byte{e.certFile: certPEM, e.keyFile: keyPEM} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.pool = x509.NewCertPool()
	e.pool.AppendCertsFromPEM(caPEM)
	if e.cert, err = tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// coreProcess is one running xray and what it printed.
type coreProcess struct {
	what string
	done chan struct{}
	mu   sync.Mutex
	out  bytes.Buffer
}

func (c *coreProcess) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(b)
}

func (c *coreProcess) tail() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.out.String()
	if len(s) > 6000 {
		s = "..." + s[len(s)-6000:]
	}
	return s
}

func (e *trafficEnv) start(t *testing.T, what string, runner []string, bin string, conf []byte) *coreProcess {
	t.Helper()
	file := filepath.Join(t.TempDir(), what+".json")
	if err := os.WriteFile(file, conf, 0o600); err != nil {
		t.Fatal(err)
	}
	args := append(append([]string{}, runner...), bin, "run", "-c", file)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	c := &coreProcess{what: what, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = c, c
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("starting the %s: %v", what, err)
	}
	go func() { _ = cmd.Wait(); close(c.done) }()
	t.Cleanup(func() { cancel(); <-c.done })
	return c
}

func (c *coreProcess) waitPort(t *testing.T, port int) {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); {
		select {
		case <-c.done:
			t.Fatalf("the %s exited:\n%s", c.what, c.tail())
		default:
		}
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the %s never listened on %s:\n%s", c.what, addr, c.tail())
}

// udpThroughSOCKS sends datagrams of growing size to an echo server through a
// SOCKS5 UDP association and wants each of them back.
func udpThroughSOCKS(socksPort int, echo string) error {
	ctl, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)), 5*time.Second)
	if err != nil {
		return err
	}
	defer ctl.Close()
	_ = ctl.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := ctl.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(ctl, make([]byte, 2)); err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if _, err := ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(ctl, reply); err != nil || reply[1] != 0 || reply[3] != 1 {
		return fmt.Errorf("udp associate: reply %v, err %v", reply, err)
	}
	relay := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(binary.BigEndian.Uint16(reply[8:]))))
	conn, err := net.Dial("udp", relay)
	if err != nil {
		return err
	}
	defer conn.Close()

	to, err := net.ResolveUDPAddr("udp", echo)
	if err != nil {
		return err
	}
	header := append([]byte{0, 0, 0, 1}, to.IP.To4()...)
	header = binary.BigEndian.AppendUint16(header, uint16(to.Port))
	buf := make([]byte, 4096)
	for i := range 20 {
		payload := bytes.Repeat([]byte{byte(i + 1)}, 60+60*i)
		if _, err := conn.Write(append(append([]byte{}, header...), payload...)); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("datagram %d (%d bytes) did not come back: %w", i, len(payload), err)
		}
		if n < 10 || !bytes.Equal(buf[10:n], payload) {
			return fmt.Errorf("datagram %d came back changed (%d bytes, want %d)", i, n-10, len(payload))
		}
	}
	return nil
}
