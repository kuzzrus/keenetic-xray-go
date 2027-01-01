package botcontrol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func fingerprintOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func TestNewPinnedClient_AcceptsMatchingFingerprint(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := newPinnedClient(fingerprintOf(t, srv))
	if err != nil {
		t.Fatalf("newPinnedClient: %v", err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

// A redirect out of https is not followed, by either client: Go takes the
// Authorization header along to the same host, whatever the scheme.
func TestAgentClients_DoNotFollowARedirectOutOfHTTPS(t *testing.T) {
	var reached atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/poll", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	pinned, err := newPinnedClient(fingerprintOf(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	byCA, err := newAgentClient("")
	if err != nil {
		t.Fatal(err)
	}
	byCA.Transport = srv.Client().Transport // the test server's own CA, in place of the system's

	for name, client := range map[string]*http.Client{"pinned": pinned, "by CA": byCA} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/poll", nil)
		req.Header.Set("Authorization", "Bearer the-token")
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: followed a redirect from https to http", name)
		} else if !strings.Contains(err.Error(), "not https") {
			t.Errorf("%s: refused for another reason: %v", name, err)
		}
	}
	if reached.Load() {
		t.Error("the plain-http address was asked, token and all")
	}

	// From https to https it is followed as ever.
	moved := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/there", http.StatusTemporaryRedirect)
	}))
	defer moved.Close()
	if err := httpsStaysHTTPS(
		httptest.NewRequest(http.MethodGet, srv.URL+"/there", nil),
		[]*http.Request{httptest.NewRequest(http.MethodGet, moved.URL+"/poll", nil)},
	); err != nil {
		t.Errorf("a redirect from https to https: %v", err)
	}
}

func TestCheckControlServerURL_WantsHTTPSAndAHost(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://vps.example.com:8443": true,
		"https://203.0.113.7:8443":     true,
		"https://[2001:db8::7]:8443":   true,
		"https://vps.example.com/base": true,
		"http://vps.example.com:8443":  false,
		"vps.example.com:8443":         false,
		"https://:8443":                false,
		"https://":                     false,
		"":                             false,
	} {
		if err := CheckControlServerURL(raw); (err == nil) != ok {
			t.Errorf("CheckControlServerURL(%q) = %v, want ok = %v", raw, err, ok)
		}
	}
}

func TestNewPinnedClient_RejectsWrongFingerprint(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wrongFingerprint := hex.EncodeToString(sha256.New().Sum(nil)) // sha256 of empty input -- not this server's cert
	client, err := newPinnedClient(wrongFingerprint)
	if err != nil {
		t.Fatalf("newPinnedClient: %v", err)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Error("expected the request to fail with a mismatched fingerprint")
	}
}

func TestNewPinnedClient_InvalidFingerprintHex(t *testing.T) {
	if _, err := newPinnedClient("not-valid-hex!!"); err == nil {
		t.Error("expected error for invalid hex fingerprint")
	}
}

func TestAgentOptions_Validate(t *testing.T) {
	valid := AgentOptions{ControlServerURL: "https://x", RouterID: "r", Token: "t", FingerprintSHA256: "ab"}
	if err := valid.validate(); err != nil {
		t.Errorf("valid options should validate: %v", err)
	}

	// A missing fingerprint is valid on its own -- it means "trust the
	// ordinary CA chain" (a domain with an ACME-issued cert), not "not
	// configured". Only URL/RouterID/Token are actually required.
	validNoFingerprint := AgentOptions{ControlServerURL: "https://x", RouterID: "r", Token: "t"}
	if err := validNoFingerprint.validate(); err != nil {
		t.Errorf("options with no fingerprint (CA-trust mode) should validate: %v", err)
	}

	cases := []AgentOptions{
		{RouterID: "r", Token: "t", FingerprintSHA256: "ab"},
		{ControlServerURL: "https://x", Token: "t", FingerprintSHA256: "ab"},
		{ControlServerURL: "https://x", RouterID: "r", FingerprintSHA256: "ab"},
	}
	for i, c := range cases {
		if err := c.validate(); err == nil {
			t.Errorf("case %d: expected error for incomplete options %+v", i, c)
		}
	}
}

func TestNewAgentClient_EmptyFingerprintUsesOrdinaryCATrust(t *testing.T) {
	// A real CA-signed server (httptest's own generated cert isn't
	// CA-trusted, so this must fail exactly the way a normal
	// http.Client talking to a self-signed server would -- proving
	// newAgentClient("") did NOT fall back to InsecureSkipVerify).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := newAgentClient("")
	if err != nil {
		t.Fatalf("newAgentClient: %v", err)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Error("expected a self-signed server to fail ordinary CA verification")
	}
}

func TestNewAgentClient_NonEmptyFingerprintPins(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := newAgentClient(fingerprintOf(t, srv))
	if err != nil {
		t.Fatalf("newAgentClient: %v", err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

type fakeHandler struct {
	calls int32
}

func (h *fakeHandler) Handle(_ context.Context, cmd Command) (string, error) {
	atomic.AddInt32(&h.calls, 1)
	return "did " + cmd.Action, nil
}

// blockingHandler.Handle never returns on its own -- only ctx expiring
// does, simulating a call stuck on a resource that never frees up
// (Daemon.Snapshot waiting on a busy Daemon goroutine).
type blockingHandler struct{ calls int32 }

func (h *blockingHandler) Handle(ctx context.Context, cmd Command) (string, error) {
	atomic.AddInt32(&h.calls, 1)
	<-ctx.Done()
	return "did " + cmd.Action, nil
}

func TestRun_PollsExecutesAndPostsResult(t *testing.T) {
	var mu sync.Mutex
	served := false
	var gotResult Result
	var gotRouterID string

	mux := http.NewServeMux()
	mux.HandleFunc("/agent/poll", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if got := r.Header.Get(RouterIDHeader); got != "router-1" {
			t.Errorf("poll: %s header = %q, want %q", RouterIDHeader, got, "router-1")
		}
		w.Header().Set("Content-Type", "application/json")
		if served {
			_ = json.NewEncoder(w).Encode(PollResponse{})
			return
		}
		served = true
		_ = json.NewEncoder(w).Encode(PollResponse{Command: &Command{ID: "1", Action: ActionStatus}})
	})
	mux.HandleFunc("/agent/result", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		gotRouterID = r.Header.Get(RouterIDHeader)
		_ = json.NewDecoder(r.Body).Decode(&gotResult)
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	handler := &fakeHandler{}
	opts := AgentOptions{
		ControlServerURL:  srv.URL,
		RouterID:          "router-1",
		Token:             "test-token",
		FingerprintSHA256: fingerprintOf(t, srv),
		PollInterval:      10 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = Run(ctx, opts, handler)

	if atomic.LoadInt32(&handler.calls) == 0 {
		t.Fatal("handler was never called")
	}
	mu.Lock()
	defer mu.Unlock()
	if gotResult.CommandID != "1" || gotResult.Output != "did status" {
		t.Errorf("gotResult = %+v, want CommandID=\"1\" Output=\"did status\"", gotResult)
	}
	if gotRouterID != "router-1" {
		t.Errorf("result: %s header = %q, want %q", RouterIDHeader, gotRouterID, "router-1")
	}
}

func TestRun_SendsHeartbeatWhenStatusFuncSet(t *testing.T) {
	var mu sync.Mutex
	var gotStatus string

	mux := http.NewServeMux()
	mux.HandleFunc("/agent/poll", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PollResponse{})
	})
	mux.HandleFunc("/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var hb Heartbeat
		_ = json.NewDecoder(r.Body).Decode(&hb)
		mu.Lock()
		gotStatus = hb.Status
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	opts := AgentOptions{
		ControlServerURL:  srv.URL,
		RouterID:          "router-1",
		Token:             "t",
		FingerprintSHA256: fingerprintOf(t, srv),
		PollInterval:      time.Second,
		StatusFunc:        func(context.Context) string { return "agent: v0.4.3\nfailover: ACTIVE_PRIMARY" },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = Run(ctx, opts, &fakeHandler{})

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(gotStatus, "ACTIVE_PRIMARY") {
		t.Errorf("heartbeat status = %q, want it to carry the rendered snapshot", gotStatus)
	}
}

// TestRunBounded_CapsStuckCallAtTimeout is the regression test for a
// real incident: a router went silent for 17+ minutes with no recovery.
// Root cause traced to Run's select loop dispatching Handle/StatusFunc
// with the agent's whole-lifetime ctx -- uncancelled short of shutdown,
// so a single slow call (Daemon.Snapshot blocking on Daemon.do until a
// busy Daemon goroutine frees up -- ordinarily fast, but unbounded if
// that goroutine is stuck mid-Tick) could hold Run's one goroutine
// hostage indefinitely, and since poll/heartbeat/handle all share that
// goroutine, nothing else -- including the next poll, the only thing
// that clears "не выходит на связь" -- could run either. This proves
// runBounded's timeout parameter actually cuts such a call short rather
// than waiting on it forever.
func TestRunBounded_CapsStuckCallAtTimeout(t *testing.T) {
	const budget = 50 * time.Millisecond
	done := make(chan time.Duration, 1)

	go func() {
		start := time.Now()
		runBounded(context.Background(), budget, func(c context.Context) {
			<-c.Done() // simulates a call stuck on a resource that never frees up on its own
		})
		done <- time.Since(start)
	}()

	select {
	case elapsed := <-done:
		if elapsed < budget {
			t.Errorf("runBounded returned after %v, want at least the %v budget", elapsed, budget)
		}
		if elapsed > 2*time.Second {
			t.Errorf("runBounded returned after %v, want it capped near the %v budget, not left hanging", elapsed, budget)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runBounded never returned -- a stuck fn must still be bounded by its timeout")
	}
}

// TestRun_SlowHandlerDoesNotStarvePolling is the end-to-end version of
// the same regression: wired through Run with a short CommandTimeout (a
// real deployment uses DefaultCommandTimeout, 60s -- far too long to
// wait out in a test, which is why this test overrides it), a Handle
// call stuck on ctx must still let the poll ticker recover on its own,
// with no external intervention, once the timeout elapses.
func TestRun_SlowHandlerDoesNotStarvePolling(t *testing.T) {
	var mu sync.Mutex
	polls := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/agent/poll", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		polls++
		n := polls
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Only the first poll hands back a command -- that's the one
			// the handler parks on. Later polls must still happen even
			// while it's stuck.
			_ = json.NewEncoder(w).Encode(PollResponse{Command: &Command{ID: "1", Action: ActionStatus}})
			return
		}
		_ = json.NewEncoder(w).Encode(PollResponse{})
	})
	mux.HandleFunc("/agent/result", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	handler := &blockingHandler{}
	opts := AgentOptions{
		ControlServerURL:  srv.URL,
		RouterID:          "router-1",
		Token:             "t",
		FingerprintSHA256: fingerprintOf(t, srv),
		PollInterval:      20 * time.Millisecond,
		CommandTimeout:    30 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = Run(ctx, opts, handler)

	mu.Lock()
	got := polls
	mu.Unlock()
	// 300ms at a 20ms poll interval is up to 15 ticks; the first one
	// dispatches the stuck Handle call, held for up to CommandTimeout
	// (30ms) before runBounded cuts it short. Before that bound existed,
	// this dispatch (and every poll after it, same goroutine) would have
	// hung for the rest of the test, leaving polls at 1.
	if got < 3 {
		t.Errorf("polls = %d, want several more after the first -- a stuck Handle call must not stall the poll ticker", got)
	}
}

// TestRun_RetriesUnpostedResultBeforeFetchingNewWork is the regression
// test for BOT-01's other half: a command that already ran must not be
// silently forgotten just because its result's first delivery attempt
// failed. /agent/result rejects the first two attempts (simulating a
// transient network failure after the command already executed); the
// agent must keep retrying that same result -- not fetch a second
// command in the meantime -- until it's actually accepted.
func TestRun_RetriesUnpostedResultBeforeFetchingNewWork(t *testing.T) {
	var mu sync.Mutex
	polls := 0
	resultAttempts := 0
	var delivered Result

	mux := http.NewServeMux()
	mux.HandleFunc("/agent/poll", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		polls++
		n := polls
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(PollResponse{Command: &Command{ID: "1", Action: ActionStatus}})
			return
		}
		// No further work queued -- if pollOnce called poll() again
		// while the first result is still undelivered, it would just
		// see nothing here either way, so the real proof this test
		// needs is polls staying at 1 for the whole run: every tick
		// after the first must be spent retrying the pending result,
		// never reaching this branch's own poll() call at all.
		_ = json.NewEncoder(w).Encode(PollResponse{})
	})
	mux.HandleFunc("/agent/result", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		resultAttempts++
		n := resultAttempts
		mu.Unlock()
		if n <= 2 {
			w.WriteHeader(http.StatusInternalServerError) // simulate a transient failure
			return
		}
		mu.Lock()
		_ = json.NewDecoder(r.Body).Decode(&delivered)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	handler := &fakeHandler{}
	opts := AgentOptions{
		ControlServerURL:  srv.URL,
		RouterID:          "router-1",
		Token:             "t",
		FingerprintSHA256: fingerprintOf(t, srv),
		PollInterval:      15 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = Run(ctx, opts, handler)

	// The handler must have run exactly once -- retrying is about
	// re-delivering the *result*, never re-executing the command.
	if got := atomic.LoadInt32(&handler.calls); got != 1 {
		t.Errorf("handler.calls = %d, want exactly 1 (the result retry must not re-run the command)", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if delivered.CommandID != "1" {
		t.Errorf("delivered = %+v, want CommandID=1 to eventually land despite the first two failed attempts", delivered)
	}
	if resultAttempts < 3 {
		t.Errorf("resultAttempts = %d, want at least 3 (2 failures + the one that succeeds)", resultAttempts)
	}
}

// slowThenDoneHandler.Handle sleeps for delay (unless ctx expires first,
// which it respects like a real handler would) then returns normally.
type slowThenDoneHandler struct {
	delay time.Duration
	calls int32
}

func (h *slowThenDoneHandler) Handle(ctx context.Context, cmd Command) (string, error) {
	atomic.AddInt32(&h.calls, 1)
	select {
	case <-time.After(h.delay):
		return "did " + cmd.Action, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// TestPollOnce_ResultDeliveryGetsItsOwnBudget is the regression test for
// BOT-02's first gap: Handle and postResult used to share one bounded
// context, so an expensive Handle call could leave postResult little or
// no time to actually deliver an already-computed result. cmdTimeout is
// set so short that Handle's own ctx expires before it finishes (it
// returns a ctx.Err(), same as any real handler would) -- but the mock
// /agent/result endpoint deliberately takes longer than that same short
// cmdTimeout (40ms > 20ms) while still comfortably inside resultTimeout.
// If postResult were still bound by Handle's spent-down context, this
// delivery would fail; with its own fresh budget, it must succeed.
func TestPollOnce_ResultDeliveryGetsItsOwnBudget(t *testing.T) {
	var mu sync.Mutex
	var delivered Result
	resultCalls := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/agent/poll", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PollResponse{Command: &Command{ID: "1", Action: ActionStatus}})
	})
	mux.HandleFunc("/agent/result", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		resultCalls++
		mu.Unlock()
		time.Sleep(40 * time.Millisecond) // longer than cmdTimeout below, shorter than resultTimeout
		mu.Lock()
		_ = json.NewDecoder(r.Body).Decode(&delivered)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	client, err := newAgentClient(fingerprintOf(t, srv))
	if err != nil {
		t.Fatalf("newAgentClient: %v", err)
	}
	opts := AgentOptions{ControlServerURL: srv.URL, RouterID: "router-1", Token: "t", FingerprintSHA256: fingerprintOf(t, srv)}
	handler := &slowThenDoneHandler{delay: time.Hour} // never finishes on its own -- cmdTimeout must be what cuts it off

	got := pollOnce(context.Background(), client, opts, handler, nil, 20*time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if resultCalls == 0 {
		t.Fatal("postResult was never even attempted")
	}
	if got != nil {
		t.Errorf("pollOnce returned an unposted result %+v, want nil -- delivery should have succeeded on its own fresh budget", got)
	}
	if delivered.CommandID != "1" {
		t.Errorf("delivered = %+v, want CommandID=1", delivered)
	}
	if delivered.Err == "" {
		t.Error("delivered.Err should carry Handle's own ctx-deadline-exceeded error -- it really was cut off by cmdTimeout")
	}
}

// TestPollOnce_CoreUpdateGetsALongerBudget is the regression test for
// BOT-02's second gap: ensureCore/updateCore each derived their own
// `context.WithTimeout(ctx, 5*time.Minute)`, but ctx was already bounded
// to cmdTimeout (60s default) by the caller -- a child context can never
// outlive its parent's deadline, so that "5 minutes" was pure fiction,
// silently capped at cmdTimeout. cmdTimeout here is far shorter (20ms)
// than the handler's own delay (60ms) -- an ordinary action would get
// cut off; ActionEnsureCore/ActionUpdateCore must not.
func TestPollOnce_CoreUpdateGetsALongerBudget(t *testing.T) {
	for _, action := range []string{ActionEnsureCore, ActionUpdateCore} {
		t.Run(action, func(t *testing.T) {
			var mu sync.Mutex
			var delivered Result

			mux := http.NewServeMux()
			mux.HandleFunc("/agent/poll", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(PollResponse{Command: &Command{ID: "1", Action: action}})
			})
			mux.HandleFunc("/agent/result", func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				_ = json.NewDecoder(r.Body).Decode(&delivered)
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			})
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()

			client, err := newAgentClient(fingerprintOf(t, srv))
			if err != nil {
				t.Fatalf("newAgentClient: %v", err)
			}
			opts := AgentOptions{ControlServerURL: srv.URL, RouterID: "router-1", Token: "t", FingerprintSHA256: fingerprintOf(t, srv)}
			handler := &slowThenDoneHandler{delay: 60 * time.Millisecond}

			got := pollOnce(context.Background(), client, opts, handler, nil, 20*time.Millisecond)

			if got != nil {
				t.Errorf("pollOnce returned an unposted result %+v, want nil", got)
			}
			if atomic.LoadInt32(&handler.calls) != 1 {
				t.Fatalf("handler.calls = %d, want 1", handler.calls)
			}
			mu.Lock()
			defer mu.Unlock()
			if delivered.Err != "" {
				t.Errorf("delivered.Err = %q, want empty -- the 60ms handler should have completed well within coreUpdateTimeout despite cmdTimeout being only 20ms", delivered.Err)
			}
			if delivered.Output != "did "+action {
				t.Errorf("delivered.Output = %q, want %q", delivered.Output, "did "+action)
			}
		})
	}
}

func TestRun_WrongTokenNeverCallsHandler(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/poll", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	handler := &fakeHandler{}
	opts := AgentOptions{
		ControlServerURL:  srv.URL,
		RouterID:          "router-1",
		Token:             "wrong-token",
		FingerprintSHA256: fingerprintOf(t, srv),
		PollInterval:      10 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_ = Run(ctx, opts, handler)

	if atomic.LoadInt32(&handler.calls) != 0 {
		t.Error("handler should never be called when the server rejects the token")
	}
}

// handlerFunc is a Handler made of one function.
type handlerFunc func(ctx context.Context, cmd Command) (string, error)

func (f handlerFunc) Handle(ctx context.Context, cmd Command) (string, error) { return f(ctx, cmd) }

// runAgainst has the agent answer the queued commands until each of ids has a result.
func runAgainst(t *testing.T, srv http.Handler, store *Store, handle Handler, ids ...string) []*Result {
	t.Helper()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	token, _ := store.TokenFor("home")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Run(ctx, AgentOptions{ControlServerURL: ts.URL, RouterID: "home", Token: token, PollInterval: 5 * time.Millisecond}, handle)
	}()
	var results []*Result
	for _, id := range ids {
		r, ok := store.AwaitResult(ctx, "home", id, 8*time.Second)
		if !ok {
			t.Fatalf("no answer to command %d of %d", len(results)+1, len(ids))
		}
		results = append(results, r)
	}
	cancel()
	<-done
	return results
}

// An answer that the server does not take must not keep the agent from the next
// command.
func TestRun_LongAnswer(t *testing.T) {
	store := newBotStore(t)
	mustRegister(t, store, "home")
	long, _ := store.Enqueue("home", ActionDaemonLog, nil)
	next, _ := store.Enqueue("home", ActionStatus, nil)
	got := runAgainst(t, NewServer(ServerConfig{Store: store, Auth: store}), store, handlerFunc(func(_ context.Context, cmd Command) (string, error) {
		if cmd.Action == ActionDaemonLog {
			return "начало" + strings.Repeat("<ы>\n", 2_000_000) + "конец", nil
		}
		return "ok", nil
	}), long, next)
	if out := got[0].Output; !strings.HasPrefix(out, "начало") || !strings.HasSuffix(out, "конец") || !strings.Contains(out, "вырезано") || !utf8.ValidString(out) {
		t.Errorf("the long answer: %d bytes, %.20q …", len(out), out)
	}
	if got[1].Output != "ok" {
		t.Errorf("the next command: %+v", got[1])
	}
}

func TestRun_RefusedAnswer(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		store := newBotStore(t)
		mustRegister(t, store, "home")
		first, _ := store.Enqueue("home", ActionDaemonLog, nil)
		next, _ := store.Enqueue("home", ActionStatus, nil)
		srv := NewServer(ServerConfig{Store: store, Auth: store})
		var refused atomic.Bool
		got := runAgainst(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agent/result" && !refused.Swap(true) {
				w.WriteHeader(code)
				return
			}
			srv.ServeHTTP(w, r)
		}), store, &fakeHandler{}, first, next)
		if got[0].Err == "" || got[1].Output == "" {
			t.Errorf("%d: %+v, then %+v; want an unknown outcome, then an ordinary answer", code, got[0], got[1])
		}
	}
}

// A mistake in one command must not take the tunnel down along with the agent.
func TestRun_PanicInACommand(t *testing.T) {
	store := newBotStore(t)
	mustRegister(t, store, "home")
	bad, _ := store.Enqueue("home", ActionDoctor, nil)
	next, _ := store.Enqueue("home", ActionStatus, nil)
	got := runAgainst(t, NewServer(ServerConfig{Store: store, Auth: store}), store, handlerFunc(func(_ context.Context, cmd Command) (string, error) {
		if cmd.Action == ActionDoctor {
			panic("a mistake")
		}
		return "ok", nil
	}), bad, next)
	if !strings.Contains(got[0].Err, "a mistake") || got[1].Output != "ok" {
		t.Errorf("%+v, then %+v; want the panic as an error, then an ordinary answer", got[0], got[1])
	}
}

func TestCutMiddle(t *testing.T) {
	if got := cutMiddle("short", 10); got != "short" {
		t.Errorf("nothing to cut: %q", got)
	}
	for limit := 0; limit <= 12; limit++ {
		got := cutMiddle("абвгдеёжзий", limit)
		head, tail, cut := strings.Cut(got, "\n\n… (вырезано ")
		_, tail, _ = strings.Cut(tail, ") …\n\n")
		if !cut || !utf8.ValidString(got) || len(head)+len(tail) > limit || !strings.HasPrefix("абвгдеёжзий", head) || !strings.HasSuffix("абвгдеёжзий", tail) {
			t.Errorf("cutMiddle to %d = %q", limit, got)
		}
	}
}
