package botcontrol

import (
	"context"
	"net/url"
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
