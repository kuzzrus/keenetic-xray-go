package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
)

// settings is the control server's own on-disk configuration. It has
// nothing to do with the router-side internal/config package -- this
// binary never runs on a router, and its shape (listen address, TLS
// material paths, Telegram token, per-router tokens) is entirely
// different. Kept in one file, expected at 0600, since most of its
// fields are secrets.
type settings struct {
	MCPOwnerID     int64             `json:"mcp_owner_id,omitempty"`
	ListenAddr     string            `json:"listen_addr"`
	PublicURL      string            `json:"public_url,omitempty"` // e.g. https://vps.example.com:8443 -- what routers dial; used in the bot's `agent configure` hints
	CertPath       string            `json:"cert_path"`
	KeyPath        string            `json:"key_path"`
	QueuePath      string            `json:"queue_path"`
	TelegramToken  string            `json:"telegram_token"`
	AllowedChatIDs []int64           `json:"allowed_chat_ids"`
	Routers        map[string]string `json:"routers,omitempty"` // optional bootstrap seed: router ID -> bearer token, carried into the runtime registry once at startup

	// Domain, when set, is a bare hostname (no scheme/port) with an A
	// record pointing at this server -- turns on ACME (Let's Encrypt):
	// the server issues and renews a real certificate for it via
	// botcontrol.NewAutocertManager and serves it alongside the
	// self-signed CertPath/KeyPath fallback, chosen per-connection by
	// SNI (botcontrol.DualCertGetter). Routers configured with `agent
	// configure` against this domain (no fingerprint arg) trust it the
	// ordinary CA way; routers already pinned to the self-signed
	// fingerprint keep working unchanged. Empty means no domain --
	// CertPath/KeyPath self-signed only, exactly today's behavior.
	Domain string `json:"domain,omitempty"`
	// AutocertCacheDir persists the ACME account and issued certificate
	// across restarts -- without it, a restart would re-issue, and
	// Let's Encrypt rate-limits how often the same domain may be
	// (re-)issued. Only read when Domain is set.
	AutocertCacheDir string `json:"autocert_cache_dir,omitempty"`
}

func defaultSettings() settings {
	return settings{
		ListenAddr:       ":8443",
		CertPath:         "/etc/keenetic-xray-control-server/server.crt",
		KeyPath:          "/etc/keenetic-xray-control-server/server.key",
		QueuePath:        "/var/lib/keenetic-xray-control-server/queue.json",
		AutocertCacheDir: "/var/lib/keenetic-xray-control-server/autocert-cache",
		Routers:          map[string]string{},
	}
}

// loadSettings reads and validates path. Unlike the router's
// config.Load, a missing or incomplete file is a hard error here -- there
// is no sensible "not configured yet" mode for a Telegram bot with no
// token or chat allowlist, so failing fast with a clear message beats
// starting up into a useless, half-configured state.
func loadSettings(path string) (settings, error) {
	s := defaultSettings()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return settings{}, fmt.Errorf("config file %s does not exist -- see docs/bot-control-design.md for the expected format", path)
	}
	if err != nil {
		return settings{}, fmt.Errorf("reading %s: %w", path, err)
	}
	if info, statErr := os.Stat(path); statErr == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "keenetic-xray-control-server: warning: %s is mode %04o (group/other can read it); it holds the Telegram token and per-router secrets -- run: chmod 600 %s\n", path, info.Mode().Perm(), path)
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return settings{}, fmt.Errorf("parsing %s: %w", path, err)
	}
	s.Domain = normalizeDomain(s.Domain)
	if err := s.validate(); err != nil {
		return settings{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// validate reports the first missing required field. Only the bot token
// and the chat allowlist have no sensible default (see loadSettings);
// routers are registered at runtime through the bot, so an empty or
// absent `routers` is fine.
func (s settings) validate() error {
	switch {
	case s.TelegramToken == "":
		return fmt.Errorf("telegram_token is required")
	case len(s.AllowedChatIDs) == 0:
		return fmt.Errorf("allowed_chat_ids must list at least one chat ID")
	case s.Domain != "" && strings.ContainsAny(s.Domain, "/:"):
		return fmt.Errorf("domain must be a bare hostname, not a URL (got %q)", s.Domain)
	}
	return nil
}

// encode is s as indented JSON, the way it is kept on disk.
func (s settings) encode() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, fmt.Errorf("refusing to save an incomplete config: %w", err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding config: %w", err)
	}
	return append(data, '\n'), nil
}

// save writes s to path at mode 0600 (it holds the Telegram token and
// every router's bearer token), creating the parent directory at 0700 if
// needed.
func (s settings) save(path string) error {
	data, err := s.encode()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("creating %s: %w", dir, err)
		}
	}
	// Not os.WriteFile: that empties the file first, and a full disk or a power
	// cut then costs the Telegram token and the token of every router.
	return atomicfile.Write(path, data, 0o600)
}
