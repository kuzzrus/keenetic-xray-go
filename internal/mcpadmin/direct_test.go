package mcpadmin

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
)

func TestDirectRouterHTTPSWithoutControlServer(t *testing.T) {
	s, key := fixture(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := s.settings
	c.Port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	c.Allow = []string{"192.168.10.0/24", "203.0.113.8"}
	c.Host = "mcp.home.keenetic.pro"
	c.Published = true
	if e := s.dir.Save("settings.json", c); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, s.config) }()
	end := time.Now().Add(5 * time.Second)
	for c.Probe(ctx) != nil {
		if time.Now().After(end) {
			t.Fatal("MCP failed to start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	target, _ := url.Parse("http://" + c.Addr())
	if target.Hostname() != "127.0.0.1" {
		t.Fatal("non-local listener")
	}
	// A TLS front-end on the router, forwarding directly to the worker.
	// No control server credentials, Telegram, relay or router registry.
	check := func(host, ip, proto string, want int) {
		t.Helper()
		proxy := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = host
			p.Out.Header.Set("X-Real-IP", ip)
			if proto != "" {
				p.Out.Header.Set("X-Forwarded-Proto", proto)
			}
		}})
		defer proxy.Close()
		req, _ := http.NewRequestWithContext(ctx, "POST", proxy.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"pending","arguments":{}}}`))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		res, e := proxy.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != want || want == 200 && !strings.Contains(string(b), "pending") {
			t.Fatalf("%s %s: %d %s", host, ip, res.StatusCode, b)
		}
	}
	check(c.Host, "203.0.113.8", "", 200)
	check(c.Host, "203.0.113.8", "http", 403)
	check(c.Host, "203.0.113.9", "https", 403)
	const lan = "router.home.arpa:8443"
	check(lan, "192.168.10.7", "https", 403)
	if _, e := s.dir.Control(ctx, []string{"lan", lan}); e != nil {
		t.Fatal(e)
	}
	check(lan, "192.168.10.7", "https", 200)
	check(lan, "192.168.10.7", "", 403)
	check(lan, "203.0.113.8", "https", 403)
	if _, e := s.dir.Control(ctx, []string{"token", mcpstate.Hash(mcpstate.Token())}); e != nil {
		t.Fatal(e)
	}
	check(lan, "192.168.10.7", "https", 401)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorAfterFault(t *testing.T) {
	s, _ := fixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	starts := 0
	supervise(ctx, s.config, time.Millisecond, func(ctx context.Context) {
		starts++
		if starts == 1 {
			return
		} // unexpected child exit
		if _, err := s.dir.Control(ctx, []string{"off"}); err != nil {
			t.Fatal(err)
		}
		if _, ok := wanted(s.dir); ok {
			t.Fatal("disabled worker should stay down")
		}
		cancel()
	})
	if starts != 2 {
		t.Fatalf("started %d times", starts)
	}
}

func TestFailedRollbackIsNotReplayed(t *testing.T) {
	s, _ := fixture(t)
	if err := s.dir.Save("pending", transaction{ID: "trial", Until: 1, Undo: "undo"}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.run = func(context.Context, string, []string, string) (output, error) {
		calls++
		return output{Code: 1}, nil
	}
	if s.recoverExpired(t.Context()) == nil {
		t.Fatal("failed compensation was ignored")
	}
	if e := s.recoverExpired(t.Context()); e != nil || calls != 1 {
		t.Fatal("unsafe automatic retry")
	}
}

func TestShellBoundsAndExit(t *testing.T) {
	out, e := run(t.Context(), "sh", nil, "echo result; echo problem >&2; exit 7")
	if e != nil || out.Code != 7 || strings.TrimSpace(out.Stdout) != "result" || strings.TrimSpace(out.Stderr) != "problem" {
		t.Fatal(out, e)
	}
	t.Setenv("KX_MCP_SLOW_TEST", "1")
	c, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	if _, err := run(c, os.Args[0], []string{"-test.run=^TestMCPSlowProcess$"}, "wait"); err == nil {
		t.Fatal("timeout ignored")
	}
	var w limited
	_, _ = io.Copy(&w, strings.NewReader(strings.Repeat("x", maxChunk*2)))
	if w.buf.Len() != maxChunk || !w.full {
		t.Fatal("uncapped output")
	}
}

func TestMCPSlowProcess(t *testing.T) {
	if os.Getenv("KX_MCP_SLOW_TEST") == "1" {
		time.Sleep(5 * time.Second)
	}
}

func TestBackupAndRestore(t *testing.T) {
	s, _ := fixture(t)
	set := func(value string) {
		if err := os.WriteFile(s.config, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	apply := func(name string, args map[string]any) {
		t.Helper()
		if _, e := invoke(t, s, name, args); e == nil {
			t.Fatal("approval missing")
		}
		approve(t, s)
		if _, e := invoke(t, s, name, args); e != nil {
			t.Fatal(e)
		}
	}
	set("old")
	apply("backup", map[string]any{"name": "a", "path": s.config})
	set("new")
	apply("restore", map[string]any{"name": "a"})
	b, _ := os.ReadFile(s.config)
	if string(b) != "old" {
		t.Fatal("restore failed")
	}
	var tx transaction
	if e := s.dir.Read("pending", &tx); e != nil {
		t.Fatal(e)
	}
	if _, e := invoke(t, s, "rollback", map[string]any{"id": tx.ID}); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(s.config)
	if string(b) != "new" {
		t.Fatal("undo failed")
	}
}
