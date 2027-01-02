package botcontrol

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// canaries is a config in which every secret is a word that nothing else
// would print, and those secrets as they are held: an address a subscription
// is fetched from is a secret as a whole.
func canaries() (*config.Config, []string) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{Remark: "vless", Address: "vless.example", Port: 443, UUID: "CANARY-UUID-6f1d2c3b"},
		{Remark: "naive", Protocol: "naive", Address: "naive.example", Port: 443, User: "alice", Password: "CANARY-PASSWORD"},
		{Remark: "awg", Protocol: "awg", Address: "awg.example", Port: 51820, AWG: &config.AmneziaWGParams{
			PrivateKey: "CANARY-AWG-PRIVATE", PresharedKey: "CANARY-AWG-PSK", HeaderProtectionKey: "CANARY-AWG-HPK",
		}},
	}
	cfg.Subscription = &config.Subscription{URL: "https://sub.example/CANARY-SUBSCRIPTION"}
	cfg.PrimarySource = &config.SlotSource{URL: "https://p.example/CANARY-PRIMARY-SOURCE"}
	cfg.BackupSource = &config.SlotSource{URL: "https://b.example/CANARY-BACKUP-SOURCE"}
	cfg.WGTransport.XraySecretKey = "CANARY-WG-SECRET"
	cfg.WGTransport.PSK = "CANARY-WG-PSK"
	cfg.RCI.Token = "CANARY-RCI-TOKEN"
	return cfg, []string{
		"CANARY-UUID-6f1d2c3b", "CANARY-PASSWORD",
		"CANARY-AWG-PRIVATE", "CANARY-AWG-PSK", "CANARY-AWG-HPK",
		"https://sub.example/CANARY-SUBSCRIPTION", "https://p.example/CANARY-PRIMARY-SOURCE", "https://b.example/CANARY-BACKUP-SOURCE",
		"CANARY-WG-SECRET", "CANARY-WG-PSK", "CANARY-RCI-TOKEN",
		"CANARY-AGENT-TOKEN",
	}
}

// A command that fails tends to echo what it was run with -- an xray that
// rejects its config, an ndmc line, a request that was refused -- and the
// answer goes to a chat. None of the secrets the router holds may be in it.
func TestRouterHandler_ScrubsEverySecretItHolds(t *testing.T) {
	cfg, secrets := canaries()
	h := &RouterHandler{Config: cfg, AgentToken: "CANARY-AGENT-TOKEN"}

	echoed := "xray: config rejected: " + strings.Join(secrets, " | ") +
		"\nGET https://sub.example/CANARY-SUBSCRIPTION: 403" +
		"\nAuthorization: Bearer CANARY-AGENT-TOKEN"
	got := h.scrubSecrets(echoed)
	if strings.Contains(got, "CANARY") {
		t.Errorf("a secret got through:\n%s", got)
	}
	if !strings.Contains(got, "xray: config rejected") || !strings.Contains(got, "403") {
		t.Errorf("what was not a secret is gone as well:\n%s", got)
	}
}

// The agent's token is kept out of an answer even where there is no config.
func TestRouterHandler_ScrubsTheAgentTokenWithoutAConfig(t *testing.T) {
	h := &RouterHandler{AgentToken: "CANARY-AGENT-TOKEN"}
	if got := h.scrubSecrets("401: bad token CANARY-AGENT-TOKEN"); strings.Contains(got, "CANARY") {
		t.Errorf("got through: %s", got)
	}
}

// A secret that is part of another leaves nothing of the longer one behind,
// and a value too short to tell from ordinary text is left alone.
func TestRouterHandler_ScrubSecrets_NestedAndShort(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.Profile{
		{Remark: "a", Address: "a.example", Port: 443, UUID: "hunter2"},
		{Remark: "b", Protocol: "naive", Address: "b.example", Port: 443, User: "u", Password: "hunter2-and-more"},
		{Remark: "c", Protocol: "naive", Address: "c.example", Port: 443, User: "u", Password: "on"},
	}
	h := &RouterHandler{Config: cfg}
	got := h.scrubSecrets("connection to hunter2-and-more failed, then hunter2")
	if strings.Contains(got, "hunter2") || strings.Contains(got, "and-more") {
		t.Errorf("part of a secret is left: %q", got)
	}
	if !strings.Contains(got, "connection") {
		t.Errorf("a two-letter password was cut out of ordinary words: %q", got)
	}
}

// A request that fails names the address it was made to, and a secret is
// spelled there the way a URL spells it.
// A source given with the command is in no config when the command fails, and
// the failure quotes it: as it was given, and as net/url writes it, with the
// password starred and the token in the path all there.
func TestRouterHandler_ScrubsTheSourceOfAFailedCommand(t *testing.T) {
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer refused.Close()
	src := strings.Replace(refused.URL, "http://", "http://user:pa55word@", 1) + "/sub/TOKEN-IN-THE-PATH?key=TOKEN-IN-THE-QUERY"

	h := &RouterHandler{Config: config.Default()}
	for _, action := range []string{ActionSetPrimarySource, ActionSetBackupSource} {
		out, err := h.Handle(context.Background(), Command{Action: action, Args: []string{src}})
		if err == nil {
			t.Fatalf("%s: a source that answers 403 was taken (%q)", action, out)
		}
		for _, secret := range []string{"TOKEN-IN-THE-PATH", "TOKEN-IN-THE-QUERY", "pa55word"} {
			if strings.Contains(out+err.Error(), secret) {
				t.Errorf("%s: %q in the answer: %q / %v", action, secret, out, err)
			}
		}
	}
	// What net/url makes of a URL is cut as well as what was typed.
	typed := "https://user:p@ss@h.example/a b?x=1"
	parsed, err := url.Parse(typed)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{typed, parsed.String(), parsed.Redacted()} {
		if got := cutSources("Get \""+form+"\": refused", typed); strings.Contains(got, "h.example") {
			t.Errorf("cutSources left %q in %q", form, got)
		}
	}
	if got := cutSources("ports 3080 3081", "3080"); got != "ports 3080 3081" {
		t.Errorf("cutSources took a word that is no link: %q", got)
	}
	// net/http stars the password its own way in the error of a request, which
	// is not the way URL.Redacted does.
	starred := `Get "https://user:***@h.example/a%20b?x=1": dial tcp: refused`
	if got := cutSources(starred, typed); strings.Contains(got, "h.example") || !strings.HasSuffix(got, `": dial tcp: refused`) {
		t.Errorf("cutSources made %q of the address as net/http writes it", got)
	}
}

// The address a request failed at need not be the one it was asked for: a
// provider redirects, and the error names where to. And it is not spelled the
// way it was given: the password is starred. Neither is in any config, so the
// answers of the commands that fetch keep no address's path.
func TestRouterHandler_AFailedFetchNamesNoPathAtAll(t *testing.T) {
	// A server that hangs up on whoever calls: the request fails on its way,
	// which is when its error names the address. (A port nobody listens on
	// would do, until the next listener of the test is given that very port.)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	goneURL := "http://" + ln.Addr().String()

	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, goneURL+"/cdn/TOKEN-OF-THE-REDIRECT", http.StatusFound)
	}))
	defer elsewhere.Close()

	for what, src := range map[string]string{
		"nothing listens":      strings.Replace(goneURL, "http://", "http://user:pa55word@", 1) + "/sub/TOKEN-IN-THE-PATH",
		"redirected elsewhere": elsewhere.URL + "/sub/TOKEN-IN-THE-PATH",
	} {
		// Given with the command...
		h := &RouterHandler{Config: config.Default()}
		out, err := h.Handle(context.Background(), Command{Action: ActionSetPrimarySource, Args: []string{src}})
		if err == nil {
			t.Fatalf("%s: the source was taken (%q)", what, out)
		}
		given := out + err.Error()
		// ...and kept in the config, when it is a refresh that fails.
		h = &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "config.json")}
		h.Config.PrimarySource = &config.SlotSource{URL: src}
		out, err = h.Handle(context.Background(), Command{Action: ActionSubRefresh})
		refreshed := out
		if err != nil {
			refreshed += err.Error()
		}
		for asked, answer := range map[string]string{"given with the command": given, "refreshed": refreshed} {
			for _, secret := range []string{"TOKEN-IN-THE-PATH", "TOKEN-OF-THE-REDIRECT", "pa55word"} {
				if strings.Contains(answer, secret) {
					t.Errorf("%s, %s: %q in the answer: %q", what, asked, secret, answer)
				}
			}
			// The address the request failed at is in the answer, less its
			// path: as the source it is, in the spelling of net/http, or as
			// an address nobody knew, where it was sent on to.
			failedAt := `Get "` + sourceLabel + `"`
			if what == "redirected elsewhere" {
				failedAt = `Get "` + goneURL + `/<redacted>"`
			}
			if !strings.Contains(answer, failedAt) {
				t.Errorf("%s, %s: the answer does not name the address the request failed at (%s): %q", what, asked, failedAt, answer)
			}
		}
	}
}

// cutSources is scrubSecrets with the sources a command came with and nothing
// else to look for.
func cutSources(s string, sources ...string) string {
	return (&RouterHandler{}).scrubSecrets(s, sources...)
}

// One secret may stand where another does, or begin where another ends: a
// source in the address of another, where a panel is asked to send on to; a
// password in the query of a source. Taken out one after another, and a source
// to the end of its address, the first cut took the beginning of the next
// secret with it, as far as a quote in it, and the rest of that one was left
// where it stood. Which of them it was went by the order they were cut in, so
// here it is every order.
func TestScrubSecrets_OneSecretInTheAddressOfAnother(t *testing.T) {
	const (
		first    = "https://a.example/s"
		second   = "https://b.example/o'neil/TOKEN-OF-THE-SECOND"
		password = "abc'SECRET-OF-THE-PROFILE"
		// One that ends where the second begins.
		into = "https://a.example/s?next=https://b.example/o"
	)
	said := `Get "` + first + `?next=` + second + `": EOF`
	with := func(sources ...string) *RouterHandler {
		h := &RouterHandler{Config: config.Default()}
		h.Config.Profiles = []config.Profile{{Remark: "n", Protocol: "naive", Address: "n.example", Port: 443, User: "alice", Password: password}}
		for i, u := range sources {
			switch i {
			case 0:
				h.Config.Subscription = &config.Subscription{URL: u}
			case 1:
				h.Config.PrimarySource = &config.SlotSource{URL: u}
			}
		}
		return h
	}
	for where, got := range map[string]string{
		"both kept":                               with(first, second).scrubSecrets(said),
		"both kept, the other way round":          with(second, first).scrubSecrets(said),
		"the second given with a command":         with(first).scrubSecrets(said, second),
		"the first given with a command":          with(second).scrubSecrets(said, first),
		"one given that ends where a kept begins": with(second).scrubSecrets(said, into),
		"one kept that ends where a given begins": with(into).scrubSecrets(said, second),
		"a password in the query of a kept one":   with(first).scrubSecrets(`Get "` + first + `?key=` + password + `": EOF`),
		"a password in the query of a given one":  with().scrubSecrets(`Get "`+first+`?key=`+password+`": EOF`, first),
	} {
		for _, left := range []string{"TOKEN-OF-THE-SECOND", "neil", "SECRET-OF-THE-PROFILE", "a.example", "b.example"} {
			if strings.Contains(got, left) {
				t.Errorf("%s: %q is left in %q", where, left, got)
			}
		}
		if !strings.HasPrefix(got, `Get "<`) || !strings.HasSuffix(got, `>": EOF`) {
			t.Errorf("%s: more is gone than the address: %q", where, got)
		}
	}

	// And nothing goes but what was found: a label that stood in the text
	// already is not run on to the end of anything.
	h := with(first)
	if got, want := h.scrubSecrets("EU"+sourceLabel+"Berlin via "+first+"/x, then"), "EU"+sourceLabel+"Berlin via "+sourceLabel+", then"; got != want {
		t.Errorf("scrubSecrets = %q, want %q", got, want)
	}
}

// One source may begin as another does. Cut as a piece of text, the shorter
// one left the rest of the longer behind, token and all.
func TestScrubSecrets_ASourceThatBeginsAsAnotherDoes(t *testing.T) {
	h := &RouterHandler{Config: config.Default()}
	h.Config.Subscription = &config.Subscription{URL: "https://p.example/sub"}
	h.Config.PrimarySource = &config.SlotSource{URL: "https://p.example/sub/TOKEN-OF-THE-LONGER"}
	for _, said := range []string{
		"fetching https://p.example/sub/TOKEN-OF-THE-LONGER: unexpected status 403 Forbidden",
		`Get "https://p.example/sub/TOKEN-OF-A-THIRD?x=1": EOF`,
	} {
		got := h.scrubSecrets(said)
		if strings.Contains(got, "TOKEN") || strings.Contains(got, "p.example") {
			t.Errorf("scrubSecrets(%q) = %q", said, got)
		}
		if !strings.HasSuffix(got, said[strings.LastIndex(said, ": "):]) {
			t.Errorf("scrubSecrets(%q) = %q: what went wrong is gone with the address", said, got)
		}
	}
}

func TestRouterHandler_ScrubsASecretAsAURLSpellsIt(t *testing.T) {
	const password, key = "CANARY@p:ss/w rd", "CANARY+key/with=pad=="
	cfg := config.Default()
	cfg.Profiles = []config.Profile{{Remark: "n", Protocol: "naive", Address: "n.example", Port: 443, User: "alice", Password: password}}
	cfg.WGTransport.PSK = key
	h := &RouterHandler{Config: cfg, AgentToken: "CANARY agent/token"}

	proxy := (&url.URL{Scheme: "https", User: url.UserPassword("alice", password), Host: "n.example:443"}).String()
	echoed := strings.Join([]string{
		"naive: proxy " + proxy + ": connection refused",
		"GET https://n.example/?p=" + url.QueryEscape(password) + "&psk=" + url.QueryEscape(key) + ": 403",
		"GET https://n.example/" + url.PathEscape(password) + "/" + url.PathEscape(key) + ": 404",
		"POST https://control.example/poll?token=" + url.QueryEscape(h.AgentToken) + ": 401",
		"as they are: " + password + " " + key + " " + h.AgentToken,
	}, "\n")
	got := h.scrubSecrets(echoed)
	if strings.Contains(got, "CANARY") {
		t.Errorf("a secret got through:\n%s", got)
	}
	for _, kept := range []string{"connection refused", "403", "404", "401", "alice", "n.example"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q is gone as well:\n%s", kept, got)
		}
	}
}

// What the commands that only show things answer with, on a router whose
// every secret is a canary.
func TestRouterHandler_ReadOnlyAnswersCarryNoSecret(t *testing.T) {
	cfg, secrets := canaries()
	h := &RouterHandler{Config: cfg, AgentToken: "CANARY-AGENT-TOKEN"}
	for _, action := range []string{ActionProfileList, ActionSubList, ActionFailoverShow, ActionWGTransportShow} {
		out, err := h.Handle(context.Background(), Command{Action: action})
		text := out
		if err != nil {
			text += "\n" + err.Error()
		}
		if strings.Contains(text, "CANARY") {
			t.Errorf("%s answers with a secret:\n%s", action, text)
		}
	}
	// And the canaries are where this test thinks they are: what Handle
	// scrubs is what the config holds.
	for _, secret := range secrets {
		if got := h.scrubSecrets(secret); strings.Contains(got, "CANARY") {
			t.Errorf("%q is not scrubbed: %q", secret, got)
		}
	}
}
