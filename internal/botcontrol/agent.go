package botcontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"
)

// DefaultPollInterval is how often the agent asks the control server for
// queued work when AgentOptions.PollInterval isn't set.
const DefaultPollInterval = 5 * time.Second

// DefaultHeartbeatInterval is how often the agent pushes a status
// snapshot so the router card stays fresh, when AgentOptions
// .HeartbeatInterval isn't set.
const DefaultHeartbeatInterval = 30 * time.Second

// DefaultCommandTimeout bounds one dispatched unit of work -- a poll's
// Handler.Handle call, or a heartbeat's StatusFunc call -- so a slow or
// stuck one can never freeze Run's single-threaded select loop past this
// ceiling. StatusFunc and several Handle actions read the failover
// Daemon's state (RouterHandler.status -> Daemon.Snapshot), which blocks
// on Daemon.do until its own goroutine is free -- normally fast, but
// bounded only by how long a Tick takes, which grew sharply once a probe
// could retry across several URLs (internal/xrayctl.Probe). Before this,
// ctx here was the agent's whole-process lifetime context (never
// cancelled short of shutdown), so nothing capped that wait: a
// sufficiently slow Tick could stall heartbeat, which stalls poll (same
// goroutine), for as long as the Tick ran. Comfortably under
// DefaultOfflineThreshold (90s, see OfflineWatcher) so a single slow call
// can't itself cost the router an "не выходит на связь" -- the very next
// poll tick still lands in time.
const DefaultCommandTimeout = 60 * time.Second

// Handler executes one Command and returns human-readable output, or an
// error. Injected so the polling/transport code here doesn't need to
// import the concrete failover/config/subscription plumbing directly --
// see RouterHandler in commands.go for the real implementation.
type Handler interface {
	Handle(ctx context.Context, cmd Command) (output string, err error)
}

// AgentOptions configures Run.
type AgentOptions struct {
	ControlServerURL string // e.g. "https://vps.example.com:8443"
	RouterID         string
	Token            string // Bearer token; compared constant-time server-side
	// FingerprintSHA256, when set, pins the server's leaf certificate by
	// hex SHA256, SSH-host-key style -- no CA trust needed, but a new
	// certificate (the server's own, or an operator migrating hosts)
	// means reconfiguring every agent. Empty means the opposite trade:
	// ControlServerURL must resolve to a domain serving a CA-issued
	// certificate (see the control server's ACME/autocert support), and
	// the agent verifies it the ordinary way instead.
	FingerprintSHA256 string
	PollInterval      time.Duration // 0 -> DefaultPollInterval
	HeartbeatInterval time.Duration // 0 -> DefaultHeartbeatInterval
	CommandTimeout    time.Duration // 0 -> DefaultCommandTimeout

	// StatusFunc, if set, renders the status snapshot the agent pushes to
	// /agent/heartbeat so the router card stays live. Nil disables the
	// heartbeat entirely (tests, minimal deployments).
	StatusFunc func(ctx context.Context) string

	// Events, if set, is drained by Run and each value POSTed to
	// /agent/event (best-effort). Optional -- a nil channel is simply
	// never selected.
	Events <-chan Event
}

// CheckControlServerURL reports what is wrong with raw as the address of a
// control server. Nothing but https will do: the agent sends its token with
// every request, and whoever reads it on the way has the router. The bot's own
// instruction gives an https address; this is for the one typed in by hand.
func CheckControlServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("control server URL %q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("control server URL %q must be https://host[:port]: the agent's token goes with every request", raw)
	}
	return nil
}

// httpsStaysHTTPS is the agent's redirect policy. Go follows a redirect from
// https to http, and to the same host it takes the Authorization header along:
// a control server behind a careless proxy, or anybody able to answer in its
// place once, would have the token sent in the clear. The limit of ten is the
// one http.Client has by default.
func httpsStaysHTTPS(req *http.Request, via []*http.Request) error {
	if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("the control server redirects to %s://%s, which is not https: not followed", req.URL.Scheme, req.URL.Host)
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

func (o AgentOptions) validate() error {
	if o.ControlServerURL == "" || o.RouterID == "" || o.Token == "" {
		return fmt.Errorf("control server URL, router ID, and token are all required")
	}
	return nil
}

// Run polls the control server for queued commands, executes each via
// handle, and posts the result back, until ctx is cancelled. A poll that
// fails (network error, nothing queued) is silently retried on the next
// tick -- only ctx cancellation stops the loop.
func Run(ctx context.Context, opts AgentOptions, handle Handler) error {
	if err := opts.validate(); err != nil {
		return fmt.Errorf("botcontrol: %w", err)
	}

	client, err := newAgentClient(opts.FingerprintSHA256)
	if err != nil {
		return fmt.Errorf("botcontrol: %w", err)
	}

	interval := opts.PollInterval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	hbInterval := opts.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	hbTicker := time.NewTicker(hbInterval)
	defer hbTicker.Stop()

	cmdTimeout := opts.CommandTimeout
	if cmdTimeout <= 0 {
		cmdTimeout = DefaultCommandTimeout
	}
	if opts.StatusFunc != nil {
		runBounded(ctx, cmdTimeout, func(c context.Context) { sendHeartbeat(c, client, opts) }) // one right away so the card isn't blank
	}

	// unposted is a result pollOnce computed but couldn't deliver last
	// time (the command already ran -- re-running it is not an option,
	// only re-trying the delivery is). Single-slot, not a queue: Run's
	// own select loop only ever has one pollOnce in flight at a time, so
	// there's never more than one outcome waiting to be confirmed
	// delivered (BOT-01).
	var unposted *Result

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			unposted = pollOnce(ctx, client, opts, handle, unposted, cmdTimeout)
		case <-hbTicker.C:
			if opts.StatusFunc != nil {
				runBounded(ctx, cmdTimeout, func(c context.Context) { sendHeartbeat(c, client, opts) })
			}
		case ev := <-opts.Events:
			postEvent(ctx, client, opts, ev)
		}
	}
}

// runBounded derives a child context capped at timeout and runs fn with
// it, so one dispatch from Run's loop can never withhold the goroutine
// from the next select iteration past that ceiling -- see
// DefaultCommandTimeout.
func runBounded(ctx context.Context, timeout time.Duration, fn func(context.Context)) {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fn(callCtx)
}

// sendHeartbeat renders the current status via opts.StatusFunc and POSTs
// it to /agent/heartbeat so the control server's router card stays fresh.
// Best-effort; caller has checked opts.StatusFunc != nil.
func sendHeartbeat(ctx context.Context, client *http.Client, opts AgentOptions) {
	out := opts.StatusFunc(ctx)
	if out == "" {
		return
	}
	body, err := json.Marshal(Heartbeat{Status: out, Time: time.Now()})
	if err != nil {
		return
	}
	_ = doJSON(ctx, client, opts, "/agent/heartbeat", body, nil)
}

// postEvent forwards one unsolicited Event to the control server. Best
// -effort: a failure is dropped, the next poll proceeds regardless.
func postEvent(ctx context.Context, client *http.Client, opts AgentOptions, ev Event) {
	body, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_ = doJSON(ctx, client, opts, "/agent/event", body, nil)
}

// resultTimeout bounds delivering one Result -- a small JSON POST, never
// a genuinely slow operation, so it gets its own short, fixed budget
// rather than sharing whatever's left of a slow command's own timeout.
// Separate from cmdTimeout on purpose (BOT-02): before this, Handle and
// postResult ran under the *same* bounded context, so an expensive
// Handle call could leave postResult little or no time of its own to
// actually deliver an already-computed result.
const resultTimeout = 15 * time.Second

// pollFetchTimeout bounds the /agent/poll round trip itself -- also
// small and fixed, independent of whatever the fetched command's own
// execution budget turns out to be.
const pollFetchTimeout = 15 * time.Second

// coreUpdateTimeout is the real execution budget for ActionEnsureCore/
// ActionUpdateCore -- fetching, verifying and installing a multi-MB
// xray-core binary over a possibly slow router WAN. Both handlers
// already derived their own `context.WithTimeout(ctx, 5*time.Minute)`
// expecting this -- but a child context can never outlive its parent's
// deadline, and ctx there was always the same cmdTimeout-bounded (60s
// default) context every other command got, so that "5 minutes" was
// pure fiction, silently capped at whatever cmdTimeout actually was
// (BOT-02). Handle now gets a context genuinely bounded by this for
// just these two actions, derived fresh rather than nested inside a
// tighter one.
const coreUpdateTimeout = 5 * time.Minute

// commandTimeout picks Handle's execution budget for action -- the
// default for ordinary (fast) commands, coreUpdateTimeout for the two
// genuinely slow ones. See coreUpdateTimeout's own doc comment.
func commandTimeout(action string, def time.Duration) time.Duration {
	switch {
	case action == ActionEnsureCore || action == ActionUpdateCore:
		return coreUpdateTimeout
	case installsPackages(action):
		// May run `opkg update` + `opkg install`: see depsInstallTimeout.
		if def > depsInstallTimeout {
			return def
		}
		return depsInstallTimeout
	default:
		return def
	}
}

// pollOnce delivers a still-unposted result (if unposted is non-nil, from
// a previous call's failed postResult) before asking for new work, then
// executes at most one newly-dequeued command. It returns the result
// that still needs delivering on the *next* call -- nil once everything
// in flight has actually reached the control server, or was turned down
// there for good (see refusedForGood).
//
// Retrying the delivery, not the command: a command that already ran
// must never run a second time just because its result got lost in
// transit (BOT-01) -- re-sending the same already-computed Result is
// always safe, re-executing an arbitrary command (self-update, a daemon
// restart, ...) usually isn't.
//
// Each phase gets its own runBounded call rather than one call covering
// this whole function, so a slow Handle can't eat into postResult's own
// budget (BOT-02) and a genuinely slow command (see commandTimeout) can
// get more room than an ordinary one without also loosening the ceiling
// on poll/postResult, which never need it.
func pollOnce(ctx context.Context, client *http.Client, opts AgentOptions, handle Handler, unposted *Result, cmdTimeout time.Duration) *Result {
	if unposted != nil {
		var stillUnposted *Result
		runBounded(ctx, resultTimeout, func(c context.Context) {
			if err := postResult(c, client, opts, *unposted); err != nil && !refusedForGood(err) {
				stillUnposted = unposted // still not delivered -- retry again next tick
			}
		})
		// Delivered (or not): either way, new work waits for the next
		// regular tick rather than also polling in this same call.
		return stillUnposted
	}

	var cmd *Command
	runBounded(ctx, pollFetchTimeout, func(c context.Context) {
		cmd, _ = poll(c, client, opts) // an error here just means nothing to do this tick
	})
	if cmd == nil {
		return nil
	}

	var result Result
	runBounded(ctx, commandTimeout(cmd.Action, cmdTimeout), func(c context.Context) {
		output, err := handleCommand(c, handle, *cmd)
		result = Result{CommandID: cmd.ID, Output: output, Completed: time.Now()}
		if err != nil {
			result.Err = err.Error()
		}
	})

	var unpostedResult *Result
	runBounded(ctx, resultTimeout, func(c context.Context) {
		if perr := postResult(c, client, opts, result); perr != nil && !refusedForGood(perr) {
			unpostedResult = &result
		}
	})
	return unpostedResult
}

// handleCommand is handle.Handle with a panic turned into an error: the agent
// shares its process with the tunnel, and a mistake in one command must not take
// that down.
func handleCommand(ctx context.Context, handle Handler, cmd Command) (output string, err error) {
	defer func() {
		if p := recover(); p != nil {
			output, err = "", fmt.Errorf("внутренняя ошибка на роутере: %v\n\n%s", p, debug.Stack())
		}
	}()
	return handle.Handle(ctx, cmd)
}

func poll(ctx context.Context, client *http.Client, opts AgentOptions) (*Command, error) {
	var resp PollResponse
	if err := doJSON(ctx, client, opts, "/agent/poll", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Command, nil
}

func postResult(ctx context.Context, client *http.Client, opts AgentOptions, result Result) error {
	body, err := resultBody(result)
	if err != nil {
		return err
	}
	return doJSON(ctx, client, opts, "/agent/result", body, nil)
}

// resultBody is result as JSON, cut down to what the control server takes.
func resultBody(result Result) ([]byte, error) {
	output, errText := result.Output, result.Err
	for limit := maxResultBytes / 2; ; limit /= 2 {
		body, err := json.Marshal(result)
		if err != nil || len(body) <= maxResultBytes {
			return body, err
		}
		result.Output, result.Err = cutMiddle(output, limit), cutMiddle(errText, limit)
	}
}

// cutMiddle leaves the beginning and the end of s, some limit bytes together: a
// report starts with what it is about, and a log ends with the news.
func cutMiddle(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	head, tail := limit/2, len(s)-limit/2
	for head > 0 && !utf8.RuneStart(s[head]) {
		head--
	}
	for tail < len(s) && !utf8.RuneStart(s[tail]) {
		tail++
	}
	return fmt.Sprintf("%s\n\n… (вырезано %d КБ: ответ слишком длинный) …\n\n%s", s[:head], (tail-head)>>10, s[tail:])
}

// statusError is an answer other than 200 from the control server.
type statusError struct {
	path, status string
	code         int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("POST %s: unexpected status %s", e.path, e.status)
}

// refusedForGood reports whether the control server has turned the request itself
// down, and would again. Work has to go on without a result of that kind: until it
// is delivered the agent fetches nothing else. A 401 is about who is asking, and
// may pass.
func refusedForGood(err error) bool {
	var e *statusError
	return errors.As(err, &e) && (e.code == http.StatusBadRequest || e.code == http.StatusRequestEntityTooLarge)
}

func doJSON(ctx context.Context, client *http.Client, opts AgentOptions, path string, body []byte, out any) error {
	url := strings.TrimRight(opts.ControlServerURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+opts.Token)
	req.Header.Set(RouterIDHeader, opts.RouterID)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &statusError{path: path, status: resp.Status, code: resp.StatusCode}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// newAgentClient returns the *http.Client the agent dials the control
// server with. An empty fingerprintHex means ControlServerURL is trusted
// the ordinary way -- a real CA-issued certificate for a domain (see the
// control server's ACME/autocert support) -- and this is just
// http.Client with sane defaults, no custom TLSClientConfig at all.
// Otherwise it's newPinnedClient: trusts exactly one TLS leaf
// certificate, the one whose SHA256 fingerprint matches fingerprintHex,
// SSH-host-key style, not a CA chain -- deliberate, not a workaround,
// for a self-signed certificate ordinary CA verification would always
// reject.
func newAgentClient(fingerprintHex string) (*http.Client, error) {
	if fingerprintHex == "" {
		return &http.Client{Timeout: 30 * time.Second, CheckRedirect: httpsStaysHTTPS}, nil
	}
	return newPinnedClient(fingerprintHex)
}

func newPinnedClient(fingerprintHex string) (*http.Client, error) {
	want, err := hex.DecodeString(fingerprintHex)
	if err != nil {
		return nil, fmt.Errorf("invalid fingerprint %q: %w", fingerprintHex, err)
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // VerifyPeerCertificate below does the real check
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("no certificate presented")
				}
				got := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(got[:], want) != 1 {
					return fmt.Errorf("certificate fingerprint mismatch")
				}
				return nil
			},
		},
	}
	return &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: httpsStaysHTTPS}, nil
}
