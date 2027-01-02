package mcpadmin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func fixture(t *testing.T) (*server, string) {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.json")
	d := mcpstate.For(cfg)
	key := mcpstate.Token()
	s := mcpstate.Settings{Enabled: true, Digest: mcpstate.Hash(key), Port: 19000, Allow: []string{"127.0.0.1", "192.0.2.0/24"}}
	if err := d.Save("settings.json", s); err != nil {
		t.Fatal(err)
	}
	return &server{dir: d, config: cfg, settings: s, run: run}, key
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSDKThroughHTTPSProxy(t *testing.T) {
	s, key := fixture(t)
	s.settings.Host = "router.test"
	if err := s.dir.Save("settings.json", s.settings); err != nil {
		t.Fatal(err)
	}
	h := s.handler()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = "router.test"
		r.Header.Set("X-Real-IP", "192.0.2.2")
		r.Header.Set("X-Forwarded-Proto", "https")
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	hc := srv.Client()
	tr := hc.Transport
	hc.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("Authorization", "Bearer "+key)
		return tr.RoundTrip(r)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "check", Version: "1"}, nil)
	session, e := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: hc}, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	tools, e := session.ListTools(ctx, nil)
	if e != nil || len(tools.Tools) < 10 {
		t.Fatal(e)
	}
	result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "pending", Arguments: map[string]any{}})
	if e != nil || result.IsError {
		t.Fatalf("call: %v %+v", e, result)
	}
}

func TestGate(t *testing.T) {
	s, key := fixture(t)
	h := s.protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("header leaked")
		}
		w.WriteHeader(204)
	}))
	for _, tc := range []struct {
		header, value string
		want          int
	}{
		{"", "", 204}, {"Authorization", "Bearer invalid", 401}, {"Origin", "null", 403}, {"Origin", "https://router.test", 403}, {"X-Real-IP", "192.0.2.2", 403}, {"X-Forwarded-For", "127.0.0.1", 403}, {"Host", "rebind.test", 403}, {"Remote", "192.0.2.2:111", 403},
	} {
		r := httptest.NewRequest("POST", s.settings.URL(), nil)
		r.RemoteAddr = "127.0.0.1:2345"
		r.Header.Set("Authorization", "Bearer "+key)
		switch tc.header {
		case "Host":
			r.Host = tc.value
		case "Remote":
			r.RemoteAddr = tc.value
		case "":
		default:
			r.Header.Set(tc.header, tc.value)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: %d", tc.header, w.Code)
		}
	}
	c := s.settings
	c.Host = "router.test"
	r := httptest.NewRequest("POST", c.URL(), nil)
	r.RemoteAddr = "127.0.0.1:123"
	r.Header.Set("X-Forwarded-Proto", "https")
	for _, ip := range []string{"", "10.0.0.1", "192.0.2.2, 1.2.3.4", "192.0.2.2"} {
		r.Header.Set("X-Real-IP", ip)
		if permitted(r, c) != (ip == "192.0.2.2") {
			t.Fatal(ip)
		}
	}
}

func invoke(t *testing.T, s *server, name string, args map[string]any) (any, error) {
	t.Helper()
	b, _ := json.Marshal(args)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return s.call(t.Context(), name, m, s.settings.Digest)
}
func approve(t *testing.T, s *server) {
	t.Helper()
	q, ok := s.dir.Pending()
	if !ok {
		t.Fatal("no approval")
	}
	if _, err := s.dir.Control(t.Context(), []string{"approve", q.ID}); err != nil {
		t.Fatal(err)
	}
}

func TestOwnerApprovalAndColdRollback(t *testing.T) {
	s, _ := fixture(t)
	path := s.config
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"path": path, "data": "bmV3"}
	if _, err := invoke(t, s, "file_write", args); err == nil {
		t.Fatal("no approval")
	}
	approve(t, s)
	args["data"] = "YQ=="
	if _, err := invoke(t, s, "file_write", args); err == nil {
		t.Fatal("changed input")
	}
	approve(t, s)
	if _, err := invoke(t, s, "file_write", args); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "a" {
		t.Fatal("write failed")
	}
	var p transaction
	if err := s.dir.Read("pending", &p); err != nil {
		t.Fatal(err)
	}
	p.Until = 1
	if err := s.dir.Save("pending", p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.dir.Control(t.Context(), []string{"revoke"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := wanted(s.dir); !ok {
		t.Fatal("recovery skipped")
	}
	if e := Serve(t.Context(), path); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(path)
	if string(b) != "old" {
		t.Fatal("failed cold recovery")
	}
	if _, ok := wanted(s.dir); ok {
		t.Fatal("unexpected listener")
	}
}

func TestShellAndRCI(t *testing.T) {
	s, _ := fixture(t)
	s.run = func(_ context.Context, n string, args []string, input string) (output, error) {
		if n == "ndmc" {
			return output{Stdout: "interface Bridge0"}, nil
		}
		if n != "sh" || len(args) != 0 || input != "echo example\n" {
			return output{}, fmt.Errorf("args")
		}
		return output{Stdout: "example"}, nil
	}
	args := map[string]any{"script": "echo example", "rollback": "true"}
	if _, e := invoke(t, s, "shell", args); e == nil {
		t.Fatal("approval skipped")
	}
	approve(t, s)
	if _, e := invoke(t, s, "shell", args); e != nil {
		t.Fatal(e)
	}
	var tx transaction
	if e := s.dir.Read("pending", &tx); e != nil {
		t.Fatal(e)
	}
	if _, e := invoke(t, s, "confirm", map[string]any{"id": tx.ID}); e != nil {
		t.Fatal(e)
	}
	if _, e := invoke(t, s, "shell", args); e == nil {
		t.Fatal("approval replayed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/rci/" || r.Method != "POST" || string(body) != "[{}]" || r.Header.Get("X-Ndma-Tkn") != "sample" {
			t.Error("bad request")
		}
		_, _ = w.Write([]byte("[{}]"))
	}))
	defer srv.Close()
	if e := os.WriteFile(s.config, []byte(fmt.Sprintf(`{"rci":{"url":"%s","token":"sample"}}`, srv.URL)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := s.rci(t.Context(), []byte("[{}]")); e != nil {
		t.Fatal(e)
	}
	log, _ := os.ReadFile(s.dir.Path("audit.log"))
	if strings.Contains(string(log), "example") {
		t.Fatal("audit leaked input")
	}
}
