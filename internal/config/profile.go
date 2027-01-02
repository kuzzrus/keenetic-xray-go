// Package config defines the persisted configuration shape (profiles,
// failover/agent settings), VLESS URI parsing, and Xray-core JSON config
// generation shared by the production and isolated-pretest instances.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Profile is a single server entry, parsed from a raw share link (vless://
// or naive+https://) or one entry of a subscription.
//
// Protocol selects which egress this profile means: "" (or "vless", the
// historical default -- every profile predating this field is one) routes
// straight out through an Xray vless outbound, using most of the fields
// below. "naive" instead runs through the naive sidecar (see
// internal/naivecore and the failover package's process manager) -- it
// only uses Remark/Address/Port/User/Password/SNI; the VLESS-specific
// fields (UUID, Flow, Network, REALITY material, transport tuning, ...)
// stay zero and are ignored by Validate/ImportKey/GenerateXrayConfig for
// it. One Profile type (not a type per protocol) so a single []Profile
// pool, subscription list, and failover slot can hold a mix of both.
type Profile struct {
	Remark   string `json:"remark"`
	Protocol string `json:"protocol,omitempty"` // "" | "vless" -> vless outbound; "naive" -> the naive sidecar
	Address  string `json:"address"`
	Port     int    `json:"port"`
	SNI      string `json:"sni,omitempty"` // vless TLS/REALITY serverName; also naive's Chrome-TLS SNI to Address

	// User/Password: naive's Basic-auth credentials to the upstream Caddy
	// forward_proxy. Unused by vless.
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`

	// UUID and everything below is vless-only.
	UUID       string `json:"uuid"`
	Encryption string `json:"encryption"` // almost always "none"
	Flow       string `json:"flow,omitempty"`

	Network  string `json:"network"`  // tcp | ws | grpc | xhttp -- NOT h2/h3/http, removed upstream (XR-01)
	Security string `json:"security"` // none | tls | reality

	Fingerprint string   `json:"fingerprint,omitempty"` // fp=
	ALPN        []string `json:"alpn,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"` // pbk= (REALITY)
	ShortID     string   `json:"short_id,omitempty"`   // sid= (REALITY)
	SpiderX     string   `json:"spider_x,omitempty"`   // spx= (REALITY)

	Path        string `json:"path,omitempty"`         // ws/h2/xhttp
	Host        string `json:"host,omitempty"`         // ws/h2/xhttp Host header
	ServiceName string `json:"service_name,omitempty"` // grpc
	HeaderType  string `json:"header_type,omitempty"`  // tcp
	Mode        string `json:"mode,omitempty"`         // xhttp: packet-up | stream-up | stream-one

	// XHTTPExtra is the raw JSON from a share link's `extra=` parameter --
	// the xhttp transport-tuning blob that carries `xmux` (connection
	// reuse), `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `xPaddingBytes`
	// and so on. Dropping it makes every new connection redo the full
	// xhttp + REALITY handshake. GenerateXrayConfig merges these keys into
	// `xhttpSettings` verbatim, so new upstream tuning fields work without
	// a code change here.
	XHTTPExtra json.RawMessage `json:"xhttp_extra,omitempty"`

	// AWG holds AmneziaWG's own fields (Protocol == "amneziawg" only) --
	// see AmneziaWGParams' own doc comment. Address/Port above are the
	// *server's* endpoint (from the link's [Peer] Endpoint), matching
	// every other protocol's "which server" convention; AWG.Address is
	// the unrelated client-side tunnel-internal address.
	AWG *AmneziaWGParams `json:"awg,omitempty"`
}

// AmneziaWGParams holds AmneziaWG (AWG) obfuscation parameters and the
// underlying WireGuard fields, exactly as ParseAmneziaWGURI extracted
// them from a vpn:// link's decoded .conf text. Every AWG-specific field
// (Jc through DisableCookies) is a plain string, carried verbatim all the
// way to the patched xray-core's own UAPI write -- see
// packaging/xray-core/amneziawg-<tag>.patch and
// docs/HANDOFF-amneziawg.md. Some are plain integers, some are min-max
// ranges ("5-60"), I1-I5 are amneziawg-go's own "<b 0xHEX><r N>"
// byte-blob/random-fill notation, RandomTrailers/DisableCookies are the
// .conf's own "on"/"off" spelling (not Go's true/false -- the patched
// core's own JSON bridge converts that, along with HeaderProtectionKey's
// base64-to-hex conversion; both confirmed necessary live, see the
// handoff doc's debugging-arc section). This project never parses,
// validates, or reinterprets any of it -- only relays what the link
// gives it.
type AmneziaWGParams struct {
	PrivateKey string         `json:"private_key"`
	Address    AWGAddressList `json:"address"` // client's tunnel-internal address(es), e.g. ["10.8.1.2/32"] or dual-stack ["10.8.1.2/32", "fd00::2/128"]
	DNS        []string       `json:"dns,omitempty"`
	MTU        int            `json:"mtu,omitempty"`

	PeerPublicKey       string   `json:"peer_public_key"`
	PresharedKey        string   `json:"preshared_key,omitempty"`
	AllowedIPs          []string `json:"allowed_ips,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`

	Jc                     string `json:"jc,omitempty"`
	Jmin                   string `json:"jmin,omitempty"`
	Jmax                   string `json:"jmax,omitempty"`
	S1                     string `json:"s1,omitempty"`
	S2                     string `json:"s2,omitempty"`
	S3                     string `json:"s3,omitempty"`
	S4                     string `json:"s4,omitempty"`
	H1                     string `json:"h1,omitempty"`
	H2                     string `json:"h2,omitempty"`
	H3                     string `json:"h3,omitempty"`
	H4                     string `json:"h4,omitempty"`
	I1                     string `json:"i1,omitempty"`
	I2                     string `json:"i2,omitempty"`
	I3                     string `json:"i3,omitempty"`
	I4                     string `json:"i4,omitempty"`
	I5                     string `json:"i5,omitempty"`
	HeaderProtectionKey    string `json:"header_protection_key,omitempty"`
	ContentPaddingAddition string `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         string `json:"rekey_after_time,omitempty"`
	RekeyTimeout           string `json:"rekey_timeout,omitempty"`
	RejectAfterTime        string `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       string `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   string `json:"max_handshake_attempts,omitempty"`
	RandomTrailers         string `json:"random_trailers,omitempty"`
	DisableCookies         string `json:"disable_cookies,omitempty"`
}

// AWGAddressList is AmneziaWGParams.Address's own type (AWG-02): a
// dual-stack client tunnel address like "10.8.1.2/32, fd00::2/128" needs
// to become two separate entries in xray's own config address array, not
// one string with a comma inside it. UnmarshalJSON accepts either a JSON
// array (the shape this project now always writes) or a single JSON
// string (comma-split the same way ParseAmneziaWGURI's own DNS/
// AllowedIPs fields already are), so a config.json saved by a build from
// before this fix keeps loading correctly instead of failing to parse.
type AWGAddressList []string

func (a *AWGAddressList) UnmarshalJSON(data []byte) error {
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = multi
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	*a = splitTrimmedCSV(single)
	return nil
}

// Validate checks that a Profile has the fields required to generate a
// working egress -- an Xray vless outbound, or (Protocol == "naive") the
// naive sidecar.
func (p *Profile) Validate() error {
	if p.Address == "" {
		return fmt.Errorf("missing address")
	}
	if p.Port <= 0 || p.Port > 65535 {
		return fmt.Errorf("invalid port %d", p.Port)
	}
	switch p.Protocol {
	case "", "vless":
		return p.validateVLESS()
	case "naive":
		return p.validateNaive()
	case "amneziawg":
		return p.validateAmneziaWG()
	default:
		return fmt.Errorf("unsupported protocol %q", p.Protocol)
	}
}

func (p *Profile) validateVLESS() error {
	if p.UUID == "" {
		return fmt.Errorf("missing uuid")
	}
	switch p.Network {
	case "tcp", "ws", "grpc", "xhttp":
	// XR-01: h2/h3/http are deliberately NOT accepted -- real
	// XTLS/Xray-core (verified against v26.9.9's own
	// infra/conf/transport_internet.go) removed all three
	// (`case "h2", "h3", "http": return "", errors.PrintRemovedFeatureError(...)`)
	// and refuses to start with any of them. Accepting them here would
	// let a profile pass local validation and save cleanly, only to
	// have the real binary refuse to start -- a failure mode with
	// nothing in this project's own logs to explain it.
	default:
		return fmt.Errorf("unsupported network %q", p.Network)
	}
	switch p.Security {
	case "none", "tls", "reality":
	default:
		return fmt.Errorf("unsupported security %q", p.Security)
	}
	if p.Security == "reality" {
		if p.PublicKey == "" {
			return fmt.Errorf("reality security requires public_key")
		}
		// XR-01: short_id is deliberately NOT required. Verified against
		// v26.9.9's own infra/conf/transport_security.go: the client-side
		// REALITY branch only checks ShortId's *maximum* length (16 hex
		// chars); hex.Decode on an empty string returns (0, nil), not an
		// error, so an empty short_id decodes cleanly to 8 zero bytes and
		// the profile builds and connects fine -- REALITY servers commonly
		// list "" among their own shortIds for exactly this reason. This
		// project's own validator used to reject that case outright,
		// refusing to save a profile the real binary would have accepted.
		if p.SNI == "" {
			return fmt.Errorf("reality security requires sni (the server name to present in the TLS handshake)")
		}
	}
	if len(p.XHTTPExtra) > 0 {
		var obj map[string]any
		if err := json.Unmarshal(p.XHTTPExtra, &obj); err != nil {
			return fmt.Errorf("xhttp_extra must be a JSON object: %w", err)
		}
		if p.Network == "xhttp" { // nothing else puts it into the config
			if err := validateXHTTPDownload(p.XHTTPExtra); err != nil {
				return &legacySettingError{err}
			}
		}
	}
	return nil
}

// validateNaive checks the fields the naive sidecar needs: Basic-auth
// credentials to the upstream Caddy forward_proxy server. naive does its
// own TLS (a real Chrome stack, not Xray's) and carries no UUID or REALITY
// material, so Network/Security/etc are meaningless for it and unchecked.
func (p *Profile) validateNaive() error {
	if p.User == "" {
		return fmt.Errorf("naive: missing user")
	}
	if p.Password == "" {
		return fmt.Errorf("naive: missing password")
	}
	return nil
}

// validateAmneziaWG checks the fields a working AmneziaWG tunnel actually
// needs: the standard WireGuard identity/endpoint (private key, peer
// public key; Address/Port are already checked above). Every AWG
// obfuscation field is optional -- absent simply means that UAPI key
// never gets sent at all (see the patched core's own client.go), so none
// of them are checked here.
// tunables are the AmneziaWG settings that go to the core as they are written,
// by the key the patched core reads them under: it hands each to the fork as
// one line of its UAPI.
func (a *AmneziaWGParams) tunables() map[string]string {
	return map[string]string{
		"jc": a.Jc, "jmin": a.Jmin, "jmax": a.Jmax,
		"s1": a.S1, "s2": a.S2, "s3": a.S3, "s4": a.S4,
		"h1": a.H1, "h2": a.H2, "h3": a.H3, "h4": a.H4,
		"i1": a.I1, "i2": a.I2, "i3": a.I3, "i4": a.I4, "i5": a.I5,
		"headerProtectionKey":    a.HeaderProtectionKey,
		"contentPaddingAddition": a.ContentPaddingAddition,
		"rekeyAfterTime":         a.RekeyAfterTime,
		"rekeyTimeout":           a.RekeyTimeout,
		"rejectAfterTime":        a.RejectAfterTime,
		"keepaliveTimeout":       a.KeepaliveTimeout,
		"maxHandshakeAttempts":   a.MaxHandshakeAttempts,
		"randomTrailers":         a.RandomTrailers,
		"disableCookies":         a.DisableCookies,
	}
}

// maxUDPPayload is the most one UDP datagram carries over IPv4. A junk packet and
// a signature packet (I1-I5) of AmneziaWG are each sent as one, so neither can be
// longer whatever a profile says.
const maxUDPPayload = 65507

// awgMaxJunkPackets is the most junk packets AmneziaWG sends ahead of a handshake:
// the protocol gives Jc the range 1..128.
const awgMaxJunkPackets = 128

// validateAWGSignature checks the lengths in one signature packet (I1-I5), which
// the fork takes as written: `<r N>`, `<rc N>` and `<rd N>` are N random bytes,
// letters or digits (device/obf_rand*.go, strconv.Atoi and nothing else) and
// `<b 0x..>` the bytes given. The packet is allocated for their sum at the first
// handshake, where a negative length panics the whole xray process and a huge one
// takes the router's memory. Everything else in the notation is the fork's to
// refuse, which it does with an error.
func validateAWGSignature(spec string) error {
	total := 0
	for rest := spec; ; {
		start := strings.IndexByte(rest, '<')
		if start < 0 {
			return nil
		}
		end := strings.IndexByte(rest[start:], '>')
		if end < 0 {
			return nil
		}
		tag := strings.Fields(rest[start+1 : start+end])
		rest = rest[start+end+1:]
		if len(tag) == 0 {
			continue
		}
		val := ""
		if len(tag) > 1 {
			val = tag[1]
		}
		switch tag[0] {
		case "r", "rc", "rd":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return fmt.Errorf("<%s %s>: the length must be a non-negative integer", tag[0], val)
			}
			if n > maxUDPPayload {
				return fmt.Errorf("<%s %s>: more than a UDP datagram carries (%d bytes)", tag[0], val, maxUDPPayload)
			}
			total += n
		case "b":
			total += len(strings.TrimPrefix(val, "0x")) / 2
		}
		if total > maxUDPPayload {
			return fmt.Errorf("the packet is longer than a UDP datagram carries (%d bytes)", maxUDPPayload)
		}
	}
}

func (p *Profile) validateAmneziaWG() error {
	if p.AWG == nil {
		return fmt.Errorf("amneziawg: missing AWG parameters")
	}
	if p.AWG.PrivateKey == "" {
		return fmt.Errorf("amneziawg: missing private key")
	}
	if p.AWG.PeerPublicKey == "" {
		return fmt.Errorf("amneziawg: missing peer public key")
	}
	// AWG-03: every DNS entry must be a bare IP address (no port, no
	// CIDR) -- verified against real Xray-core's own
	// proxy/wireguard/client.go: NewClient feeds each one straight into
	// netip.MustParseAddr with no validation of its own, so a bad entry
	// (a hostname, a typo, anything not a plain address) panics the
	// *entire* xray process the moment this profile is used, not just
	// this one connection. Confirmed this project's own AWG-03 gap
	// (upstream's behavior, not something the patch touches): nothing
	// validated a .conf's DNS line before this. "local" used to be the
	// one other value ("use the system resolver"); upstream dropped it
	// before v26.9.30 (#6771, docs/HANDOFF-amneziawg.md), and every core
	// this build installs refuses a config that has it.
	if len(p.AWG.DNS) == 1 && p.AWG.DNS[0] == "local" {
		return &legacySettingError{fmt.Errorf("amneziawg: dns entry %q is not a valid IP address", "local")}
	}
	for _, d := range p.AWG.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			return fmt.Errorf("amneziawg: dns entry %q is not a valid IP address (real Xray-core panics the whole process on one that isn't)", d)
		}
	}
	// Each of these is one line of the fork's UAPI, which the patched core
	// writes as "key=value\n": a line break inside a value ends it and starts a
	// command of its own, and an empty line ends the whole transaction, peer
	// and all. A vpn:// link cannot carry one (it is read line by line); a
	// hand-written config.json can.
	for key, v := range p.AWG.tunables() {
		if strings.ContainsAny(v, "\r\n") {
			return &legacySettingError{fmt.Errorf("amneziawg: %s holds a line break", key)}
		}
	}
	// AWG-04: jc/jmin/jmax feed straight into the AmneziaWG fork's own
	// strconv.ParseUint(value, 10, 32) with no cross-validation of its
	// own (kuzzrus/amneziawg-go@58a3db1, device/uapi.go) -- a Jmin >
	// Jmax then reaches device.JunkPackets()'s `min+fastrandn(max-min)`
	// as an unsigned subtraction, wrapping to near 2^32 and allocating
	// a multi-gigabyte []byte per junk packet, OOM-crashing xray on a
	// router with 128-512MB RAM. Reachable from this project's own
	// .conf-file-upload / URI import (internal/config/amneziawguri.go
	// copies jmin/jmax verbatim, no validation), not just a
	// hand-edited config, so it's validated here rather than left to
	// the fork's own (missing) check.
	//
	// The fork also builds the whole series of junk packets in memory
	// before it sends the first (JunkPackets again), at every handshake:
	// jc and jmax have no bound there either, and jc=100000 with
	// jmin=jmax=1400 is 140 MB. So both get the bound the protocol has.
	if p.AWG.Jc != "" {
		jc, err := strconv.ParseUint(p.AWG.Jc, 10, 32)
		if err != nil {
			return fmt.Errorf("amneziawg: jc %q is not a valid non-negative integer", p.AWG.Jc)
		}
		if jc > awgMaxJunkPackets {
			return &legacySettingError{fmt.Errorf("amneziawg: jc (%d) is more than the %d junk packets AmneziaWG sends ahead of a handshake", jc, awgMaxJunkPackets)}
		}
	}
	if (p.AWG.Jmin == "") != (p.AWG.Jmax == "") {
		return fmt.Errorf("amneziawg: jmin and jmax must be set together")
	}
	if p.AWG.Jmin != "" {
		jmin, err := strconv.ParseUint(p.AWG.Jmin, 10, 32)
		if err != nil {
			return fmt.Errorf("amneziawg: jmin %q is not a valid non-negative integer", p.AWG.Jmin)
		}
		jmax, err := strconv.ParseUint(p.AWG.Jmax, 10, 32)
		if err != nil {
			return fmt.Errorf("amneziawg: jmax %q is not a valid non-negative integer", p.AWG.Jmax)
		}
		if jmin > jmax {
			return fmt.Errorf("amneziawg: jmin (%d) must not exceed jmax (%d) -- the AmneziaWG fork's JunkPackets() underflows the gap and allocates a multi-gigabyte buffer otherwise", jmin, jmax)
		}
		if jmax > maxUDPPayload {
			return &legacySettingError{fmt.Errorf("amneziawg: jmax (%d) is more than a UDP datagram carries (%d bytes)", jmax, maxUDPPayload)}
		}
	}
	for i, spec := range []string{p.AWG.I1, p.AWG.I2, p.AWG.I3, p.AWG.I4, p.AWG.I5} {
		if err := validateAWGSignature(spec); err != nil {
			return &legacySettingError{fmt.Errorf("amneziawg: i%d: %w", i+1, err)}
		}
	}
	return nil
}

// ImportKey is a stable identity for the *server endpoint* a Profile
// points at: the connection coordinates that decide which server this
// is, with the display name and every credential deliberately left out.
// Renaming a profile or rotating its UUID/REALITY keys/naive password
// keeps the same ImportKey; changing protocol, host, port, transport,
// security mode, SNI, Host header, path, gRPC service, tcp header type, or
// xhttp mode makes it a different server.
//
// It exists so a failover slot fed from a subscription can be re-found in
// a later fetch whose provider reordered or renamed its nodes -- a
// positional or Remark selector would silently resolve to a different
// server. 16 hex chars (64 bits) is far more than enough to tell a
// handful of subscription entries apart.
func (p *Profile) ImportKey() string {
	lc := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	protocol := lc(p.Protocol)
	if protocol == "" {
		protocol = "vless"
	}
	network := lc(p.Network)
	if network == "h2" {
		network = "http"
	}
	// Path and ServiceName stay case-sensitive (URL paths and gRPC
	// service names are); everything else is lowercased so trivial
	// provider formatting differences don't fork the identity. User and
	// Password (naive) are credentials, not identity -- left out, same as
	// UUID/PublicKey/ShortID.
	fields := []string{
		protocol,
		lc(p.Address),
		strconv.Itoa(p.Port),
		network,
		lc(p.Security),
		lc(p.SNI),
		lc(p.Host),
		strings.TrimSpace(p.Path),
		strings.TrimSpace(p.ServiceName),
		lc(p.Mode),
		lc(p.HeaderType),
	}
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x1f")))
	return hex.EncodeToString(sum[:8])
}

// Subscription is the persisted metadata for a configured subscription URL.
// Fetch/decode/parse/refresh logic lives in internal/subscription (M2);
// this is just the storage shape, kept here since it's part of Config.
type Subscription struct {
	URL           string    `json:"url"`
	LastFetchedAt time.Time `json:"last_fetched_at,omitempty"`
	PrimaryKey    string    `json:"primary_key,omitempty"` // matched by Profile.Remark
	BackupKey     string    `json:"backup_key,omitempty"`
}

const (
	// DefaultSubscriptionRefreshHours is how often the daemon refreshes the
	// subscription by itself when the config says nothing.
	DefaultSubscriptionRefreshHours = 12
	// MaxSubscriptionRefreshHours caps the configurable interval at a week.
	MaxSubscriptionRefreshHours = 168
)

// SubscriptionRefreshInterval is how often the daemon should refresh the
// subscription by itself; 0 means never (switched off).
func (c *Config) SubscriptionRefreshInterval() time.Duration {
	if c.SubscriptionNoAutoRefresh {
		return 0
	}
	h := c.SubscriptionRefreshHours
	if h <= 0 {
		h = DefaultSubscriptionRefreshHours
	}
	return time.Duration(h) * time.Hour
}

// SetSubscriptionAutoRefresh applies what the operator typed for the automatic
// refresh -- "off", "on", or an interval in whole hours -- shared by the CLI's
// `subscription auto` and the bot's /sub_auto. A number also switches it on.
func (c *Config) SetSubscriptionAutoRefresh(arg string) error {
	switch a := strings.ToLower(strings.TrimSpace(arg)); a {
	case "off":
		c.SubscriptionNoAutoRefresh = true
	case "on":
		c.SubscriptionNoAutoRefresh = false
	default:
		h, err := strconv.Atoi(a)
		if err != nil || h < 1 || h > MaxSubscriptionRefreshHours {
			return fmt.Errorf("%q: нужно off, on или число часов 1..%d", arg, MaxSubscriptionRefreshHours)
		}
		c.SubscriptionRefreshHours, c.SubscriptionNoAutoRefresh = h, false
	}
	return nil
}

// SlotSource records where a single failover slot's profile came from, so
// primary and backup can be fed from independent links or subscriptions.
// URL is a secret (kept in the 0600 config.json, never echoed); Selector
// picks one entry from a multi-profile subscription (an index, a Remark
// substring, or "" / "first" for the first).
//
// ImportKey is the stable identity (Profile.ImportKey) of the profile
// this slot last resolved to. It's the real anchor: a subscription
// provider that reorders or renames its nodes would make a positional or
// Remark Selector silently point at a different server, so once a slot
// has resolved once we re-find that same server by ImportKey and only
// fall back to Selector if it's genuinely gone. Empty on configs written
// before this field existed; backfilled on the next refresh.
type SlotSource struct {
	URL       string `json:"url"`
	Selector  string `json:"selector,omitempty"`
	ImportKey string `json:"import_key,omitempty"`
}

// FailoverConfig holds the tunable health-check/failover parameters.
type FailoverConfig struct {
	CheckIntervalSeconds      int    `json:"check_interval_seconds"`
	FailuresRequired          int    `json:"failures_required"`
	RecoverySuccessesRequired int    `json:"recovery_successes_required"`
	CooldownCycles            int    `json:"cooldown_cycles"`
	RollbackBackoffSeconds    int    `json:"rollback_backoff_seconds"`
	HealthCheckURL            string `json:"health_check_url"`
	// HealthCheckFallbackURLs are asked, in order, when HealthCheckURL fails
	// or takes too long -- insurance against that one endpoint being the
	// thing that's actually down or throttled, independent of the tunnel.
	// One answer from any of them is enough.
	HealthCheckFallbackURLs []string `json:"health_check_fallback_urls,omitempty"`
	// CheckRetries/CheckRetryDelaySeconds: extra attempts against the same
	// URL, within a single Tick, before moving to the next URL or counting
	// the tick as a failure. Smooths over a single sub-second blip that a
	// bare "N consecutive ticks" counter would otherwise treat the same as
	// a real outage.
	CheckRetries           int `json:"check_retries"`
	CheckRetryDelaySeconds int `json:"check_retry_delay_seconds"`
	SOCKSPort              int `json:"socks_port"`
	HTTPPort               int `json:"http_port"`
	// Keep the numbers across a disable/enable cycle. Old configs enable both.
	SOCKSDisabled bool `json:"socks_disabled,omitempty"`
	HTTPDisabled  bool `json:"http_disabled,omitempty"`
	PretestPort   int  `json:"pretest_port"`
	// PrimaryStuckWarnHours: after this long carrying traffic on backup
	// without primary recovering, the daemon pushes ONE advisory to the
	// bot (the operator otherwise only learns it by opening /doctor).
	// Re-armed once primary is live again. 0 disables.
	//
	// Written out at zero too: left out, as it used to be, it came back from
	// the next load as the default three hours, and "off" lasted until the
	// daemon restarted.
	PrimaryStuckWarnHours int `json:"primary_stuck_warn_hours"`
	// QualitySweepMinutes: how often the daemon probes *every* saved
	// profile (not just the live one) through a throwaway isolated xray,
	// so `status` can show which backups are actually reachable before a
	// failover ever picks one. Sequential, never touches live traffic.
	// 0 disables; otherwise 15..1440.
	QualitySweepMinutes int `json:"quality_sweep_minutes,omitempty"`
}

// QualitySweepEnabled reports whether the periodic all-profiles health
// sweep is configured to run.
func (f FailoverConfig) QualitySweepEnabled() bool { return f.QualitySweepMinutes > 0 }

// PrimaryStuckWarnAfter is PrimaryStuckWarnHours as a Duration; zero
// means the advisory is off.
func (f FailoverConfig) PrimaryStuckWarnAfter() time.Duration {
	return time.Duration(f.PrimaryStuckWarnHours) * time.Hour
}

// DefaultFailoverConfig returns the plan's defaults: the numbers given
// directly (3 attempts / 10s interval / symmetric counts) plus the
// cooldown/backoff/port defaults proposed and flagged as open to tuning.
// The fallback-URL/retry defaults mirror the reference installer
// (keenetic_xray_installer's watchdog: CHECK_URLS + CHECK_RETRIES) --
// loaded into an *existing* config.json that predates these fields too,
// since Load starts from these defaults before unmarshalling over them.
func DefaultFailoverConfig() FailoverConfig {
	return FailoverConfig{
		CheckIntervalSeconds:      10,
		FailuresRequired:          3,
		RecoverySuccessesRequired: 3,
		CooldownCycles:            2,
		RollbackBackoffSeconds:    300,
		HealthCheckURL:            "https://www.gstatic.com/generate_204",
		HealthCheckFallbackURLs: []string{
			"https://cp.cloudflare.com/generate_204",
			"http://connectivitycheck.gstatic.com/generate_204",
		},
		CheckRetries:           1,
		CheckRetryDelaySeconds: 2,
		SOCKSPort:              1080,
		HTTPPort:               1081,
		PretestPort:            11080,
		PrimaryStuckWarnHours:  3,
	}
}

// AgentConfig holds control-server connectivity settings for the optional
// remote-control agent (M9). Disabled by default.
type AgentConfig struct {
	Enabled           bool   `json:"enabled"`
	ControlServerURL  string `json:"control_server_url,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	TokenFile         string `json:"token_file,omitempty"`
	RouterID          string `json:"router_id,omitempty"`
}

const (
	VariantMini = "mini"
	VariantFull = "full"
)

// Proxy0Config controls whether the daemon points Keenetic's Proxy
// interface at the local Xray inbound (via `keenetic-xray proxy0`), so
// LAN traffic can be policy-routed through the proxy. On by default (see
// config.Default); when enabled the inbound binds 0.0.0.0 instead of
// loopback so Proxy0 can reach it.
type Proxy0Config struct {
	Enabled   bool   `json:"enabled"`
	Interface string `json:"interface,omitempty"` // "" -> "Proxy0"; also Proxy1, Proxy2, ...
	Protocol  string `json:"protocol,omitempty"`  // "" -> "socks5"; also "http"
	LANIP     string `json:"lan_ip,omitempty"`    // override; "" -> auto-detect via ndmc

	// MSSClamp is the TCP MSS forced on forwarded connections while
	// Proxy0 is on -- the fix for a PMTU black hole where the tunnel
	// (Proxy0 -> xray -> xhttp/reality) can't carry full 1460-MSS
	// segments, so large transfers (video) stall ~20s on retransmit.
	// 0 -> the default DefaultMSSClamp; a negative value disables it;
	// a positive value is used as-is (1200..1452).
	MSSClamp int `json:"mss_clamp,omitempty"`

	// DisableHealthCheck turns off the Keenetic-side connectivity check
	// this project binds to the Proxy interface (internal/keenetic.
	// HealthCheckProfile). With the check on -- the default -- a dead
	// xray makes Keenetic drop the interface's IP layer and every `auto`
	// route through it falls back to the ISP: blocked destinations stay
	// unreachable, as they would without a tunnel, but everything else
	// keeps working. Without it the interface stays up with nothing
	// behind it -- its upstream is the router itself, always reachable --
	// and every listed destination black-holes until xray is back, which
	// took a whole network offline when the USB stick with Entware failed
	// to mount at boot (2026-09-26). Set this only to get that behaviour
	// on purpose, as a kill switch that never lets listed traffic leave
	// through the ISP. See the proxy0-no-failover memory.
	DisableHealthCheck bool `json:"disable_health_check,omitempty"`
}

// DefaultMSSClamp is the MSS applied when Proxy0.MSSClamp is 0. Chosen
// conservatively: 1500 WAN MTU minus IP/TCP (40) minus TLS record and
// xhttp/VLESS framing headroom.
const DefaultMSSClamp = 1360

// MSSClampValue resolves Proxy0.MSSClamp to the MSS to enforce, or 0 for
// "don't clamp".
func (p Proxy0Config) MSSClampValue() int {
	switch {
	case p.MSSClamp < 0:
		return 0
	case p.MSSClamp == 0:
		return DefaultMSSClamp
	default:
		return p.MSSClamp
	}
}

// MSSClampText renders Proxy0.MSSClamp for humans: "авто (1360)", an
// explicit value, or "выкл".
func (p Proxy0Config) MSSClampText() string {
	switch {
	case p.MSSClamp < 0:
		return "выкл"
	case p.MSSClamp == 0:
		return fmt.Sprintf("авто (%d)", DefaultMSSClamp)
	default:
		return strconv.Itoa(p.MSSClamp)
	}
}

// ParseMSSClampArg maps a CLI/bot token to the value stored in
// Proxy0.MSSClamp: "auto" -> 0 (use DefaultMSSClamp), "off" -> -1
// (disable), a decimal -> itself, range-checked to 1200..1452.
func ParseMSSClampArg(s string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "auto", "default", "":
		return 0, nil
	case "off", "none", "disable", "0":
		return -1, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("mss %q: нужно число 1200..1452, либо auto / off", s)
	}
	if n < 1200 || n > 1452 {
		return 0, fmt.Errorf("mss %d вне диапазона 1200..1452 (auto = %d, off — отключить)", n, DefaultMSSClamp)
	}
	return n, nil
}

// WGTransportConfig manages an in-router WireGuard carrier from Keenetic
// into the local xray: LAN -> WireguardN -> xray `wireguard` inbound ->
// VLESS/xhttp out. An alternative to Proxy0/SOCKS as the way selected
// traffic reaches the tunnel -- the two coexist, and which traffic uses
// which is chosen per `routes` list or by Keenetic policy. Off by
// default. All the key material is generated by the daemon, never
// user-entered: XraySecretKey/XrayPublicKey is xray's WG keypair (xray
// is the "server"), KeeneticPublicKey is read back off the interface
// after the router generates its own, PSK is shared both ways.
type WGTransportConfig struct {
	Enabled bool `json:"enabled"`

	// Iface is the Keenetic interface this owns ("Wireguard4"). The
	// daemon picks the lowest free one on first enable and pins it here
	// so re-runs are stable.
	Iface string `json:"iface,omitempty"`
	Port  int    `json:"port,omitempty"` // xray WG inbound UDP port; 0 -> DefaultWGPort
	Addr  string `json:"addr,omitempty"` // the /32 the Keenetic side takes on the tunnel; "" -> DefaultWGAddr
	MTU   int    `json:"mtu,omitempty"`  // 0 -> DefaultWGMTU

	XraySecretKey     string `json:"xray_secret_key,omitempty"`
	XrayPublicKey     string `json:"xray_public_key,omitempty"`
	KeeneticPublicKey string `json:"keenetic_public_key,omitempty"`
	PSK               string `json:"psk,omitempty"`
}

// TunTransportConfig manages a Keenetic OpkgTun interface backed by xray's
// own `tun` inbound: LAN -> OpkgTunN -> xray tun inbound -> VLESS/xhttp
// out. The third way selected traffic can reach the tunnel, next to
// Proxy0/SOCKS and the WG transport -- all three coexist. Unlike Proxy0 it
// can go offline: the interface only has carrier while xray holds the
// device, and Keenetic withdraws every `auto` route through it within about
// a second of that ending, so listed traffic falls back to the ISP by
// itself. Nothing but the interface name is generated or exchanged -- the
// kernel device is created by ndm, xray just attaches to it by name. Off by
// default.
type TunTransportConfig struct {
	Enabled bool `json:"enabled"`

	// Iface is the Keenetic interface this owns ("OpkgTun0"). Picked on
	// first enable (the lowest free one) and pinned here so re-runs are
	// stable.
	Iface string `json:"iface,omitempty"`
	Addr  string `json:"addr,omitempty"` // the /32 the Keenetic side takes on the interface; "" -> DefaultTunAddr
	MTU   int    `json:"mtu,omitempty"`  // 0 -> DefaultTunMTU
}

// RCIConfig toggles reading the running config over the local RCI JSON
// API. URL is the router-local base (scheme + host + port), default
// DefaultRCIURL. Up to KeeneticOS 5.1 RCI needs no credentials on
// 127.0.0.1; 5.2 wants an access token even there.
type RCIConfig struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"` // "" -> DefaultRCIURL
	// Token is the RCI access token KeeneticOS 5.2+ requires, created in
	// the web UI (Пользователи и доступ → Токены доступа) and sent as the
	// X-Ndma-Tkn header. It carries administrator rights on the router:
	// config.json is 0600, Redacted masks it, and the bot scrubs it from
	// anything it sends back.
	Token string `json:"token,omitempty"`
}

// DefaultRCIURL is where KeeneticOS's ndhttpd answers RCI on the router
// itself. Port 79 is the historical command port; `keenetic-xray rci
// probe` also tries 80 and stores whichever answers.
const DefaultRCIURL = "http://127.0.0.1:79"

func (r RCIConfig) BaseURL() string {
	if r.URL == "" {
		return DefaultRCIURL
	}
	return r.URL
}

// ValidRCIToken is a sanity check on a pasted RCI token: one word of
// base64/URL-safe characters, 16 to 512 long. It catches a pasted
// sentence or a copy cut short; whether the router accepts the token
// only a probe can tell.
func ValidRCIToken(s string) bool {
	if len(s) < 16 || len(s) > 512 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("+/=_.-", r):
		default:
			return false
		}
	}
	return true
}

// AdaptiveRouteConfig is Susanin Phase 2: native per-IP adaptive routing
// (internal/classifier's conntrack-based detector feeding an iptables
// REDIRECT rule, internal/adaptiveroute) riding whatever vless/naive
// profile is already the live egress -- no second daemon, no DNS-routing
// conflict, unlike the Phase 1 `susanin` addon this replaces for anyone
// who turns it on. See docs/HANDOFF-susanin.md.
type AdaptiveRouteConfig struct {
	Enabled bool `json:"enabled"`
	Port    int  `json:"port,omitempty"` // xray dokodemo-door inbound port; 0 -> DefaultAdaptiveRoutePort

	// LANSubnet overrides the auto-detected LAN client subnet (CIDR,
	// e.g. "192.168.1.0/24"). "" -> the network of the router's own
	// detected LAN IP (keenetic.LANIP) with the mask the kernel has for
	// it (keenetic.LANSubnet; a /24 where that cannot be found). Set this
	// explicitly when the clients to watch are not that network.
	LANSubnet string `json:"lan_subnet,omitempty"`

	// OKTTLHours overrides how long a destination the classifier has
	// confirmed needs the tunnel (internal/classifier.Config.OKTTL)
	// stays redirected without a healthy re-check, in whole hours. <= 0
	// -> DefaultOKTTLHours. Bot-exposed as a handful of preset buttons
	// (6/12/18/24h) on the adaptive-routing screen, not free-form, but
	// the field itself takes any positive value (e.g. from the CLI).
	// Read fresh every classify tick (cmd/keenetic-xray's
	// adaptiveRouteClassifyLoop), so a change here applies live within
	// one tick -- no daemon restart, no rebindXray, unlike Enabled/
	// Port/LANSubnet, which reshape xray's own config or the REDIRECT
	// rule and do need one.
	OKTTLHours int `json:"ok_ttl_hours,omitempty"`

	// DisableRussianExclusion turns off internal/classifier's
	// ExcludedRangeLookup veto (internal/georanges, a background-
	// refreshed table of Russian-registered IPv4 space) -- false (the
	// zero value) keeps the exclusion ON by default, since this is a
	// safety fix for a real false-positive class (a LAN health-check
	// hitting a Russian-hosted server on the wrong protocol reads as
	// "looks blocked" to the conntrack-only classifier) rather than an
	// opt-in feature. The honest tradeoff, for anyone who wants this
	// off: a Russian-hosted service that later gets blocked by RKN would
	// also stop being eligible for auto-detection while this is on. See
	// the russia-ip-exclusion-plan memory for the incident this closes.
	DisableRussianExclusion bool `json:"disable_russian_ip_exclusion,omitempty"`

	// DisableDirectCheck keeps the router from trying the direct path itself
	// (internal/directpath): when an address looks blocked or a connection may
	// have been frozen, and now and then for the addresses in the tunnel. false
	// (the zero value) has it on. Without it the classifier knows only what the
	// clients' own connections show, which is nothing at all about a freeze.
	// Live within one tick, like OKTTLHours.
	DisableDirectCheck bool `json:"disable_direct_check,omitempty"`

	// DisableNames keeps the router from remembering the names of the sites that
	// have turned out to be blocked (internal/classifier's names.go), and from
	// listening to DNS answers for it (internal/dnswatch). false (the zero value)
	// has it on: whatever address such a site moves to is in the tunnel before
	// anybody connects to it. Switching it off forgets the names. Live within one
	// tick, like OKTTLHours.
	DisableNames bool `json:"disable_names,omitempty"`

	// BlockThreshold overrides internal/classifier.Config.BlockThreshold:
	// how many individually-confirmed addresses inside the same network
	// (BlockCIDRBits, a /24) must accumulate before ClrBlockPromote
	// widens the whole network into the tunnel at once, instead of every
	// address in it earning its own promotion individually. 0 (the zero
	// value, unset) -> DefaultBlockThreshold; a positive value is used
	// as-is; a *negative* value is also used as-is and disables block-
	// widening entirely (classifier.Config.BlockThreshold <= 0 skips
	// that whole pass) -- deliberately not folded into "0 means
	// disabled" the way OKTTLHours' zero value means "use the default",
	// since unlike OKTTL this field has a real, distinct disabled state
	// a caller needs to be able to select. Bot-exposed as preset buttons
	// (Откл/4/8/16) on the adaptive-routing screen, same as OKTTLHours'
	// own precedent. Exists because a large multi-service provider
	// sharing address space can trip the default threshold from
	// ordinary unrelated traffic -- confirmed live 2026-09-16: Yandex,
	// Ozon and T-Bank all had unrelated, never-blocked addresses swept
	// into the tunnel this way (internal/knownranges doesn't cover any
	// of them, so this was the naive /24 guess, not a known-range
	// widening) -- see the russia-ip-exclusion-plan memory. Read fresh
	// every classify tick, same as OKTTLHours -- applies live within one
	// tick, no daemon restart.
	BlockThreshold int `json:"block_threshold,omitempty"`

	// KnownRangeMaxWidthBits caps how far a promoted block may widen when
	// it matches a real provider CIDR (internal/classifier.Config.
	// KnownRangeMinPrefixBits -- "min prefix bits" and "max width" are the
	// same knob named from opposite ends: a *longer* required prefix is a
	// *narrower* allowed network). This is independent of BlockThreshold
	// above: BlockThreshold controls whether widening happens *at all*
	// (disabled entirely at <= 0, only the exact confirmed address is
	// ever redirected); this field controls how far it's allowed to go
	// *when* it does. Even with this field at its narrowest, the naive
	// per-tick grouping (classifier.Config.BlockCIDRBits, a hardcoded
	// /24) still applies when no known-range match qualifies -- there is
	// no setting that makes promotion redirect a single exact address
	// while leaving multi-address widening on, since the two are the
	// same mechanism.
	//
	// 0 (the zero value, unset) -> DefaultKnownRangeMinPrefixBits (18,
	// today's long-standing behavior, the PR #179/#180 incident fix --
	// see AR-03 in docs/AUDIT-2026-09-18-verified.md). A valid value is
	// 1-32; anything else is rejected by the setter, not silently
	// clamped. Bot-exposed as preset buttons on the adaptive-routing
	// screen, same shape as BlockThreshold's own. Read fresh every
	// classify tick, same as BlockThreshold -- applies live within one
	// tick, no daemon restart.
	KnownRangeMaxWidthBits int `json:"known_range_max_width_bits,omitempty"`
}

// DefaultAdaptiveRoutePort is the xray dokodemo-door inbound's port.
// Loopback-only (see config.TransparentOptions) so collision risk is low
// regardless; picked simply to be distinctive and easy to recognize in a
// `netstat`/`ss` listing.
const DefaultAdaptiveRoutePort = 12080

// DefaultOKTTLHours mirrors internal/classifier.DefaultConfig's own
// OKTTL (6h) -- duplicated as a plain constant rather than importing
// internal/classifier here (classifier stays a pure-logic leaf package
// with no config dependency of its own) so the two are two independent
// literals; if classifier's own default ever changes, update this one
// to match, tests should catch a drift either way.
const DefaultOKTTLHours = 6

// DefaultBlockThreshold mirrors internal/classifier.DefaultConfig's own
// BlockThreshold (4) -- duplicated as a plain constant rather than
// importing internal/classifier here, same reasoning as
// DefaultOKTTLHours.
const DefaultBlockThreshold = 4

// DefaultKnownRangeMinPrefixBits mirrors internal/classifier.
// DefaultConfig's own KnownRangeMinPrefixBits (18) -- duplicated as a
// plain constant rather than importing internal/classifier here, same
// reasoning as DefaultOKTTLHours/DefaultBlockThreshold.
const DefaultKnownRangeMinPrefixBits = 18

// Recommended is a with every setting of the bot's ⚙️ Дополнительно back at its
// default. What depends on the router (Port, LANSubnet) stays, and so does
// DisableRussianExclusion, which only somebody who edits config.json can have set.
func (a AdaptiveRouteConfig) Recommended() AdaptiveRouteConfig {
	a.OKTTLHours, a.BlockThreshold, a.KnownRangeMaxWidthBits = 0, 0, 0
	a.DisableDirectCheck, a.DisableNames = false, false
	return a
}

// TunedRU says what Recommended would change; nil is nothing. A setting that has
// been put at its default by hand is no difference, nor is a width cap with
// nothing to cap.
func (a AdaptiveRouteConfig) TunedRU() []string {
	var out []string
	if ttl := a.EffectiveOKTTL(); ttl != DefaultOKTTLHours*time.Hour {
		out = append(out, fmt.Sprintf("TTL %d ч", int(ttl.Hours())))
	}
	block, bits := a.EffectiveBlockThreshold(), a.EffectiveKnownRangeMinPrefixBits()
	switch {
	case block < 0:
		out = append(out, "блок откл")
	case block != DefaultBlockThreshold:
		out = append(out, fmt.Sprintf("блок %d", block))
	}
	if block > 0 && bits != DefaultKnownRangeMinPrefixBits {
		out = append(out, fmt.Sprintf("потолок /%d", bits))
	}
	if a.DisableDirectCheck {
		out = append(out, "проверка напрямую откл")
	}
	if a.DisableNames {
		out = append(out, "память на сайты откл")
	}
	return out
}

// AdaptiveTunedRU is what sets adaptive routing apart from what its switch turns
// on (botcontrol.SwitchAdaptiveOn): TunedRU, and L7 SNI if that is off.
func (c *Config) AdaptiveTunedRU() []string {
	out := c.AdaptiveRoute.TunedRU()
	if !c.L7SNI.Enabled {
		out = append(out, "узнавание сайтов по имени (L7 SNI) откл")
	}
	return out
}

// DirectCheckRU says whether the direct checks are on, and what that means.
func (a AdaptiveRouteConfig) DirectCheckRU() string {
	if a.DisableDirectCheck {
		return "проверка прямого пути: выкл — роутер судит только по соединениям клиентов"
	}
	return "проверка прямого пути: вкл — роутер сам пробует открыть подозрительные адреса мимо туннеля"
}

// NamesRU is DirectCheckRU for the memory for sites.
func (a AdaptiveRouteConfig) NamesRU() string {
	if a.DisableNames {
		return "память на сайты: выкл — каждый новый адрес заблокированного сайта роутер проверяет заново"
	}
	return "память на сайты: вкл — если сайт уже был заблокирован, его новые адреса уходят в туннель сразу"
}

func (a AdaptiveRouteConfig) EffectivePort() int {
	if a.Port > 0 {
		return a.Port
	}
	return DefaultAdaptiveRoutePort
}

// L7SNIConfig is L7 hostname detection: an NFLOG capture reading the
// TLS ClientHello SNI / plaintext HTTP Host straight off the wire
// (internal/l7sni, internal/l7capture), so a domain from the operator's
// own Routing lists gets caught and redirected even when this router's
// own DNS never sees the resolution at all -- DoH/DoT clients, apps
// with a hardcoded destination IP. A match feeds the same adaptive-
// routing ipset internal/classifier's conntrack-based detector uses
// (internal/adaptiveroute), not Routing's own NDM `object-group fqdn`
// dataplane -- that one is populated by the router's own DNS proxy
// seeing a resolution happen, which is exactly what this feature exists
// to route around, so it isn't a mechanism a manually-detected IP can
// feed into directly.
//
// QUIC (HTTP/3 over UDP/443) is a separate, opt-in step on top of that --
// see QUIC below. Its Initial packets are readable by anyone on the path
// (the keys come from the packet itself), but Encrypted Client Hello hides
// the name entirely wherever it is really in use, so whether it pays off is
// something to measure on the router first: hence "observe".
type L7SNIConfig struct {
	Enabled bool `json:"enabled"`

	// QUIC is what to do with QUIC Initial packets on UDP/443: "" or "off"
	// (not captured at all), "observe" (parsed and counted -- names seen,
	// how many carry an ECH extension -- but nothing is redirected) or "act"
	// (a name on a routes list is redirected like a TLS/HTTP one). Needs
	// Enabled; "act" additionally needs adaptive routing, like TLS/HTTP.
	QUIC string `json:"quic,omitempty"`
}

// The QUIC modes of L7SNIConfig.
const (
	L7SNIQUICOff     = "off"
	L7SNIQUICObserve = "observe"
	L7SNIQUICAct     = "act"
)

// QUICMode returns the configured QUIC mode, with anything unrecognised (a
// typo in a hand-edited config, a value from a later version) read as off.
func (c L7SNIConfig) QUICMode() string {
	switch c.QUIC {
	case L7SNIQUICObserve, L7SNIQUICAct:
		return c.QUIC
	default:
		return L7SNIQUICOff
	}
}

// EffectiveL7SNIQUIC is the QUIC mode the L7 capture actually runs with: off
// unless L7 detection itself is on; the configured "observe"/"act"
// otherwise, except that "act" with adaptive routing off is read as
// "observe" -- a match has nowhere to be redirected to, the same reason TLS
// and HTTP matching want both switches. Observing needs neither adaptive
// routing nor any route list: it only counts. Shared by the daemon's capture
// (which rules to install, what to do with a match), the CLI and the bot, so
// that all of them say the same thing about the same config.
func (c *Config) EffectiveL7SNIQUIC() string {
	if !c.L7SNI.Enabled {
		return L7SNIQUICOff
	}
	mode := c.L7SNI.QUICMode()
	if mode == L7SNIQUICAct && !c.AdaptiveRoute.Enabled {
		return L7SNIQUICObserve
	}
	return mode
}

func (a AdaptiveRouteConfig) EffectiveOKTTL() time.Duration {
	if a.OKTTLHours > 0 {
		return time.Duration(a.OKTTLHours) * time.Hour
	}
	return DefaultOKTTLHours * time.Hour
}

// EffectiveBlockThreshold returns a.BlockThreshold unchanged unless it's
// unset (0), in which case it returns DefaultBlockThreshold. Unlike
// EffectivePort/EffectiveOKTTL, a negative value is returned as-is
// rather than falling back to the default -- see BlockThreshold's own
// doc comment for why negative is a real, meaningful "disabled" state
// here, not garbage input.
func (a AdaptiveRouteConfig) EffectiveBlockThreshold() int {
	if a.BlockThreshold == 0 {
		return DefaultBlockThreshold
	}
	return a.BlockThreshold
}

// EffectiveKnownRangeMinPrefixBits returns a.KnownRangeMaxWidthBits
// unchanged unless it's unset (0), in which case it returns
// DefaultKnownRangeMinPrefixBits. Unlike BlockThreshold, there is no
// negative "disabled" state here -- a prefix-bits value is meaningless
// below 1, and the field's own doc comment covers why "no widening at
// all" is BlockThreshold's job, not this one's. Validation that a
// stored value is in 1-32 lives at the setter (RouterHandler), not
// here -- this accessor trusts whatever config.json already holds, the
// same division of responsibility EffectiveBlockThreshold uses.
func (a AdaptiveRouteConfig) EffectiveKnownRangeMinPrefixBits() int {
	if a.KnownRangeMaxWidthBits == 0 {
		return DefaultKnownRangeMinPrefixBits
	}
	return a.KnownRangeMaxWidthBits
}

// Defaults for WGTransportConfig. The address is a deliberately obscure
// RFC1918 /32 unlikely to collide with a hand-made tunnel; MTU 1280 is
// the IPv6 minimum and matches KeeneticOS's own WG default.
const (
	DefaultWGPort = 41199
	DefaultWGAddr = "172.31.209.2"
	DefaultWGMTU  = 1280
)

func (w WGTransportConfig) WGPort() int {
	if w.Port == 0 {
		return DefaultWGPort
	}
	return w.Port
}

func (w WGTransportConfig) WGAddr() string {
	if w.Addr == "" {
		return DefaultWGAddr
	}
	return w.Addr
}

func (w WGTransportConfig) WGMTU() int {
	if w.MTU == 0 {
		return DefaultWGMTU
	}
	return w.MTU
}

// Ready reports whether both sides' key material is present -- i.e. the
// xray `wireguard` inbound can actually be rendered.
func (w WGTransportConfig) Ready() bool {
	return w.XraySecretKey != "" && w.XrayPublicKey != "" && w.KeeneticPublicKey != ""
}

// EnsureKeys fills in the xray-side WG keypair and the pre-shared key if
// they're missing (the Keenetic side generates its own, read back
// separately). Idempotent; returns whether anything was generated.
func (w *WGTransportConfig) EnsureKeys() (generated bool, err error) {
	if w.XraySecretKey == "" || w.XrayPublicKey == "" {
		priv, pub, e := GenerateWGKeypair()
		if e != nil {
			return generated, e
		}
		w.XraySecretKey, w.XrayPublicKey, generated = priv, pub, true
	}
	if w.PSK == "" {
		psk, e := GenerateWGPSK()
		if e != nil {
			return generated, e
		}
		w.PSK, generated = psk, true
	}
	return generated, nil
}

// Defaults for TunTransportConfig. The address is a deliberately obscure
// RFC1918 /32 (next to the WG transport's) unlikely to collide with a
// hand-made one. MTU 1500, the LAN's own: xray terminates TCP/UDP in a
// userspace stack, so the figure never has to fit an encapsulation, and the
// interface's `adjust-mss pmtu` clamps what clients negotiate to it. Measured
// on a 2-core router (A/B/A/B, client-side and device counters): 1500 moves
// 10-15% more than the 1280 the first runs used, because the single-dispatcher
// stack that limits the throughput has fewer packets to chew through; the
// clients' segments grow from 1228 to 1448 bytes.
const (
	DefaultTunAddr = "172.31.254.2"
	DefaultTunMTU  = 1500
)

// TunAddr is the /32 the Keenetic side takes on the interface.
func (t TunTransportConfig) TunAddr() string {
	if t.Addr == "" {
		return DefaultTunAddr
	}
	return t.Addr
}

func (t TunTransportConfig) TunMTU() int {
	if t.MTU == 0 {
		return DefaultTunMTU
	}
	return t.MTU
}

// DeviceName is the kernel network device ndm creates for Iface -- the
// name xray's tun inbound has to attach to. ndm lowercases it
// ("OpkgTun0" -> "opkgtun0"; verified on KeeneticOS 5.1), unlike a
// WireGuard interface ("Wireguard4" -> "nwg0"), so the one is derived from
// the other. "" while Iface is unset or malformed.
func (t TunTransportConfig) DeviceName() string {
	if !ValidTunIface(t.Iface) {
		return ""
	}
	return strings.ToLower(t.Iface)
}

// wgIfaceRe / tunIfaceRe / routeIfaceRe: a Keenetic WireGuard interface
// name, an OpkgTun one, and the wider set a `routes` list may target (a
// Proxy, WireGuard or OpkgTun interface -- all valid `dns-proxy route`
// destinations).
var (
	wgIfaceRe    = regexp.MustCompile(`^Wireguard[0-9]+$`)
	tunIfaceRe   = regexp.MustCompile(`^OpkgTun[0-9]+$`)
	routeIfaceRe = regexp.MustCompile(`^(Proxy|Wireguard|OpkgTun)[0-9]+$`)
)

// ValidWGIface reports whether s names a Keenetic WireGuard interface.
func ValidWGIface(s string) bool { return wgIfaceRe.MatchString(s) }

// ValidTunIface reports whether s names a Keenetic OpkgTun interface.
func ValidTunIface(s string) bool { return tunIfaceRe.MatchString(s) }

// ValidRouteIface reports whether s is an acceptable RouteList.Interface:
// empty (the Proxy0 default) or a Proxy<n>/Wireguard<n>/OpkgTun<n> name.
func ValidRouteIface(s string) bool { return s == "" || routeIfaceRe.MatchString(s) }

// proxyIfaceRe matches the Keenetic Proxy interface names this project
// can drive -- Proxy0 (the default) through however many the firmware
// exposes. Deliberately not capped at a specific N: newer firmware keeps
// adding slots, and an over-tight check would reject a valid one.
var proxyIfaceRe = regexp.MustCompile(`^Proxy[0-9]+$`)

// ValidProxyIface reports whether s is an acceptable Proxy0.Interface
// value: empty (meaning the "Proxy0" default) or "Proxy<n>". Shared by
// the CLI flag parser and the bot action so both reject the same typos
// ("proxy1", "Proxy 1") with the same rule.
func ValidProxyIface(s string) bool {
	return s == "" || proxyIfaceRe.MatchString(s)
}

// IfaceName resolves Interface to a concrete name ("" -> "Proxy0"), for
// display and for passing to ndmc.
func (p Proxy0Config) IfaceName() string {
	if p.Interface == "" {
		return "Proxy0"
	}
	return p.Interface
}

// ProtoName resolves Protocol to a concrete name ("" -> "socks5").
func (p Proxy0Config) ProtoName() string {
	if p.Protocol == "" {
		return "socks5"
	}
	return p.Protocol
}

// CurrentSchemaVersion is bumped whenever config.json's shape changes in
// a way an old file needs help with. Load runs migrateConfig to bring an
// older file forward; a file from a *newer* schema is refused rather than
// silently misread.
const CurrentSchemaVersion = 1

// Config is the full persisted /opt/etc/keenetic-xray/config.json shape.
type Config struct {
	// loaded is what the file looked like when Load read this config from
	// it, or Save last wrote it: how Save tells that somebody else has
	// changed the file meanwhile. No part of the config, and not in its JSON.
	loaded loadedFile

	// SchemaVersion is 0 in any file written before this field existed;
	// migrateConfig treats 0 as "the pre-versioning shape".
	SchemaVersion int           `json:"schema_version,omitempty"`
	Variant       string        `json:"variant"` // "mini" | "full"
	Profiles      []Profile     `json:"profiles"`
	PrimaryIndex  int           `json:"primary_index"` // -1 if unset
	BackupIndex   int           `json:"backup_index"`  // -1 if unset
	Subscription  *Subscription `json:"subscription,omitempty"`
	// PrimarySource / BackupSource feed the two slots from independent
	// links or subscriptions (set via the bot's 🔗 Источники). Optional;
	// a single shared Subscription still works the old way.
	PrimarySource *SlotSource `json:"primary_source,omitempty"`
	BackupSource  *SlotSource `json:"backup_source,omitempty"`

	// SubscriptionRefreshHours is how often the daemon re-fetches the
	// subscription (and any independently-sourced slot) on its own: 0 means
	// DefaultSubscriptionRefreshHours, otherwise 1..MaxSubscriptionRefreshHours.
	// SubscriptionNoAutoRefresh switches it off (`subscription auto off`), the
	// same on/off shape as PresetsNoAutoUpdate. See SubscriptionRefreshInterval.
	SubscriptionRefreshHours  int  `json:"subscription_refresh_hours,omitempty"`
	SubscriptionNoAutoRefresh bool `json:"subscription_no_auto_refresh,omitempty"`

	Failover FailoverConfig `json:"failover"`
	Agent    AgentConfig    `json:"agent"`
	Proxy0   Proxy0Config   `json:"proxy0"`

	// WGTransport, when enabled, stands up a Keenetic WireGuard interface
	// that carries selected LAN traffic into the local xray `wireguard`
	// inbound -- an alternative router->xray hop to Proxy0/SOCKS. See
	// WGTransportConfig and internal/keenetic.ApplyWGTransport.
	WGTransport WGTransportConfig `json:"wg_transport,omitempty"`

	// TunTransport, when enabled, stands up a Keenetic OpkgTun interface
	// that xray attaches to with its `tun` inbound -- the third router->xray
	// hop, and the one that drops out of routing by itself while xray is
	// down. See TunTransportConfig and internal/keenetic.ApplyTunTransport.
	TunTransport TunTransportConfig `json:"tun_transport,omitempty"`

	// RCI, when enabled, makes the keenetic layer read the running
	// config over Keenetic's local RCI JSON API (http://127.0.0.1, no
	// auth from loopback) instead of shelling out to `ndmc -c "show
	// running-config"`. A hedge for firmware that sandboxes Entware away
	// from ndmc; writes and other reads still use ndmc. Off by default.
	RCI RCIConfig `json:"rci,omitempty"`

	// AdaptiveRoute is Susanin Phase 2 -- see AdaptiveRouteConfig's own
	// doc comment. Off by default; mutually exclusive with the Phase 1
	// `susanin` addon (internal/addons), not enforced here (that addon
	// is opkg-managed, outside this package's reach) but documented at
	// both surfaces.
	AdaptiveRoute AdaptiveRouteConfig `json:"adaptive_route,omitempty"`

	// L7SNI is L7 hostname detection -- see L7SNIConfig's own doc
	// comment. Off by default.
	L7SNI L7SNIConfig `json:"l7_sni,omitempty"`

	// XrayCoreTag pins which vendored Xray-core release this router
	// tracks. Empty -> xraycore.DefaultTag (the stable pin). Set to an
	// upstream tag (e.g. a vetted pre-release) to opt that one router
	// onto it; persisted here so a package self-update keeps the choice
	// instead of reverting to the default. internal/config can't name
	// xraycore.DefaultTag without an import cycle, so the ""-resolution
	// happens at the call sites (cmd, botcontrol) that already use it.
	XrayCoreTag string `json:"xray_core_tag,omitempty"`

	// XrayCoreFlavor picks which published build of that tag this router
	// runs: "" (no preference: any installed core is kept, the full build is
	// fetched when one is missing), "full", "lite" (the same core cut down to
	// what keenetic-xray uses -- about two fifths smaller on flash and in RAM)
	// or "superlite" (VLESS over TCP and XHTTP only, less than half the size;
	// what it cannot run: SuperliteLacks). Persisted like XrayCoreTag so a
	// package self-update keeps the choice. The names mirror the
	// xraycore.Flavor* constants (a test keeps them equal; this package can't
	// import xraycore).
	XrayCoreFlavor string `json:"xray_core_flavor,omitempty"`

	// Routing holds named lists of domains/subnets that Keenetic's
	// DNS-based routing (KeeneticOS 5.0+) should send through the Proxy0
	// interface -- i.e. through the tunnel -- while everything else stays
	// direct. internal/keenetic applies each list as an `object-group
	// fqdn` plus a `dns-proxy route`. Empty -> the daemon touches none of
	// the router's routing config.
	Routing RoutingConfig `json:"routing,omitempty"`

	// XHTTPMode, when set, forces the xhttp transport mode on every
	// xhttp profile regardless of what its share link said -- a global
	// override that survives a subscription refresh (unlike editing a
	// profile). "" keeps each link's own mode. One of
	// auto|packet-up|stream-up|stream-one.
	XHTTPMode string `json:"xhttp_mode,omitempty"`

	// XrayAccessLog turns xray's per-connection access log back on for
	// the production instance -- off by default since 2026-09-27, see
	// XrayConfigOptions.AccessLog for why. For debugging a routing
	// question ("does this connection go through xray at all?"), not for
	// everyday use: every connection becomes a write to daemon.log.
	// `keenetic-xray logs access on|off`.
	XrayAccessLog bool `json:"xray_access_log,omitempty"`

	// PresetsNoAutoUpdate turns off the daily pull of the built-in
	// routing-list presets from the repo (internal/presets.Refresh). The
	// embedded copy is then the only source until the agent is updated.
	PresetsNoAutoUpdate bool `json:"presets_no_auto_update,omitempty"`

	// PresetsSourceURL overrides where preset refreshes are fetched from
	// (default: internal/presets.DefaultSourceURL). For a fork or a
	// mirror; "" -> the default.
	PresetsSourceURL string `json:"presets_source_url,omitempty"`

	// DNS, when set, has the daemon keep Keenetic's dns-proxy pointed at
	// the chosen DNS-over-TLS / DNS-over-HTTPS upstreams. Empty -> the
	// router's DNS config is left entirely alone.
	DNS DNSConfig `json:"dns,omitempty"`
}

// DNSConfig is the desired set of secure DNS upstreams for Keenetic's
// built-in dns-proxy. Provider is a dnsupstream catalogue id (or
// "custom"/""), kept for the UI; DoT/DoH are the concrete endpoints the
// daemon reconciles onto the router. internal/keenetic only ever
// adds/removes upstreams whose IP/URL is in this project's known set, so
// a hand-added upstream is never touched.
type DNSConfig struct {
	Provider string         `json:"provider,omitempty"`
	DoT      []DNSHostTLS   `json:"dot,omitempty"`
	DoH      []DNSHostHTTPS `json:"doh,omitempty"`
}

type DNSHostTLS struct {
	IP  string `json:"ip"`
	SNI string `json:"sni"`
}

type DNSHostHTTPS struct {
	URL string `json:"url"`
}

// Configured reports whether any secure upstream is set.
func (d DNSConfig) Configured() bool { return len(d.DoT) > 0 || len(d.DoH) > 0 }

var dnsSNIRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (d DNSConfig) validate() error {
	for _, t := range d.DoT {
		if net.ParseIP(strings.TrimSpace(t.IP)) == nil {
			return fmt.Errorf("dns: DoT upstream %q: не IP-адрес", t.IP)
		}
		if !dnsSNIRe.MatchString(strings.ToLower(strings.TrimSpace(t.SNI))) {
			return fmt.Errorf("dns: DoT upstream %s: SNI %q не похож на имя хоста", t.IP, t.SNI)
		}
	}
	for _, h := range d.DoH {
		u := strings.TrimSpace(h.URL)
		if !strings.HasPrefix(u, "https://") || len(u) < len("https://a.bc/") || strings.ContainsAny(u, " \t\"") {
			return fmt.Errorf("dns: DoH upstream %q: нужен https:// URL", h.URL)
		}
	}
	return nil
}

// ValidXHTTPMode reports whether s is an acceptable XHTTPMode: empty
// (keep the link's) or one of xray's four xhttp modes.
func ValidXHTTPMode(s string) bool {
	switch s {
	case "", "auto", "packet-up", "stream-up", "stream-one":
		return true
	}
	return false
}

// RoutingConfig is the persisted set of DNS-route lists. Each list maps
// to one router-side object-group; the whole set is reconciled onto the
// router by internal/keenetic.ApplyRoutes.
type RoutingConfig struct {
	Lists []RouteList `json:"lists,omitempty"`
}

// RouteList is one named group of domains/subnets to route through a
// Proxy interface. Name is what the operator typed; the object-group on
// the router is "keenetic-xray-" + SanitizeRouteListName(Name), so this
// project's lists never collide with ones made by hand in the Keenetic
// web UI.
type RouteList struct {
	Name      string   `json:"name"`
	Entries   []string `json:"entries"`             // normalized domains + IPv4 + CIDR
	Interface string   `json:"interface,omitempty"` // "" -> Proxy0.IfaceName()
	Exclusive bool     `json:"exclusive,omitempty"` // add "reject": matched traffic is dropped, not leaked direct, when the interface is down
	Disabled  bool     `json:"disabled,omitempty"`  // keep the list but stop routing it

	// Preset, when set, is the id of the built-in list (internal/presets)
	// this list was seeded from -- "youtube", "youtube-ip". PresetRev is
	// that preset's content hash at the last sync. The bot/CLI compare
	// Entries against the embedded preset to show "update available" and
	// offer a re-sync; a plain hand-made list leaves both empty.
	Preset    string `json:"preset,omitempty"`
	PresetRev string `json:"preset_rev,omitempty"`

	// NotifiedRev is the preset revision the bot last sent a drift
	// notification for (see internal/presets.NewDrift). Distinct from
	// PresetRev -- that one moves on Sync, this one moves on notify --
	// so the daemon's daily preset refresh tells the operator about a
	// new upstream revision exactly once, not every day until they sync.
	NotifiedRev string `json:"notified_rev,omitempty"`
}

// MaxRouteEntriesPerList caps one list. Generous -- the point is to stop
// a paste of a whole geosite dump, not to be stingy.
const MaxRouteEntriesPerList = 256

var (
	routeDomainRe = regexp.MustCompile(`^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)
	routeIPish    = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?$`)
)

// RouteEntryKind distinguishes the two things a route list can hold, for
// counting in status messages.
type RouteEntryKind int

const (
	RouteDomain RouteEntryKind = iota
	RouteSubnet
)

// ClassifyRouteEntry validates and normalizes one route-list entry --
// a domain, a bare IPv4, or an IPv4 CIDR -- returning its kind and the
// canonical form to store. Rejections carry a Russian reason suitable
// for showing the operator directly.
func ClassifyRouteEntry(s string) (RouteEntryKind, string, error) {
	e := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), ".")))
	switch {
	case e == "":
		return 0, "", fmt.Errorf("пустая запись")
	case strings.Contains(e, "*"):
		return 0, "", fmt.Errorf("%q: маска * не нужна — Keenetic включает поддомены сам", s)
	case strings.Contains(e, ":"):
		return 0, "", fmt.Errorf("%q: IPv6 в v1 не поддерживается (укажи IPv4-адрес или подсеть)", s)
	}

	if routeIPish.MatchString(e) {
		return classifyRouteIP(e, s)
	}

	if routeDomainRe.MatchString(e) {
		return RouteDomain, e, nil
	}
	if strings.ContainsFunc(e, func(r rune) bool { return r > 127 }) {
		return 0, "", fmt.Errorf("%q: IDN не поддерживается — введи домен в punycode (xn--…)", s)
	}
	return 0, "", fmt.Errorf("%q: не похоже ни на домен, ни на IPv4/подсеть", s)
}

func classifyRouteIP(e, orig string) (RouteEntryKind, string, error) {
	cidr := e
	if !strings.Contains(cidr, "/") {
		cidr += "/32"
	}
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, "", fmt.Errorf("%q: некорректный IPv4/подсеть", orig)
	}
	ones, _ := ipnet.Mask.Size()
	if ones == 0 {
		return 0, "", fmt.Errorf("%q: 0.0.0.0/0 отправит в туннель весь трафик — укажи конкретные подсети", orig)
	}
	if v4 := ip.To4(); v4 == nil {
		return 0, "", fmt.Errorf("%q: только IPv4", orig)
	}
	if isReservedV4(ipnet.IP) {
		return 0, "", fmt.Errorf("%q: приватная/служебная подсеть — её не маршрутизируют в туннель", orig)
	}
	if ones == 32 {
		return RouteSubnet, ipnet.IP.String(), nil
	}
	return RouteSubnet, ipnet.String(), nil
}

// isReservedV4 reports whether the network base address is in a range
// that must never be routed through the tunnel (own LAN, loopback,
// link-local, multicast).
func isReservedV4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return true
	}
	switch {
	case v4[0] == 10:
		return true
	case v4[0] == 127:
		return true
	case v4[0] == 169 && v4[1] == 254:
		return true
	case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
		return true
	case v4[0] == 192 && v4[1] == 168:
		return true
	case v4[0] >= 224: // multicast + reserved
		return true
	}
	return false
}

// SanitizeRouteListName reduces a list name to the lowercase
// [a-z0-9-] form used for the router object-group name (after the
// "keenetic-xray-" prefix). "" means the name has nothing usable and
// must be rejected.
func SanitizeRouteListName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ':
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	if len(s) > 24 {
		s = strings.Trim(s[:24], "-")
	}
	return s
}

// ValidRouteListName reports whether name is acceptable: 1..32 chars, no
// control characters, and at least one [a-z0-9] once sanitized (so it can
// name a router object-group).
func ValidRouteListName(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" || len([]rune(n)) > 32 {
		return false
	}
	for _, r := range n {
		if r < 0x20 {
			return false
		}
	}
	return SanitizeRouteListName(name) != ""
}

// Validate checks every route list: a usable name, distinct sanitized
// (router-side) names, a valid interface, and entries that pass
// ClassifyRouteEntry, within the per-list cap.
func (rc RoutingConfig) Validate() error {
	seen := map[string]string{} // sanitized name -> original, for collision reporting
	for _, l := range rc.Lists {
		if !ValidRouteListName(l.Name) {
			return fmt.Errorf("routing list %q: name must be 1..32 chars with some latin/digits", l.Name)
		}
		san := SanitizeRouteListName(l.Name)
		if prev, ok := seen[san]; ok {
			return fmt.Errorf("routing lists %q and %q map to the same router name %q -- rename one", prev, l.Name, san)
		}
		seen[san] = l.Name

		if l.Interface != "" && !ValidRouteIface(l.Interface) {
			return fmt.Errorf("routing list %q: interface %q: want a name like Proxy0 or Wireguard4", l.Name, l.Interface)
		}
		if len(l.Entries) > MaxRouteEntriesPerList {
			return fmt.Errorf("routing list %q: %d entries, max %d", l.Name, len(l.Entries), MaxRouteEntriesPerList)
		}
		for _, e := range l.Entries {
			if _, _, err := ClassifyRouteEntry(e); err != nil {
				return fmt.Errorf("routing list %q: %w", l.Name, err)
			}
		}
	}
	return nil
}

// RouteIface resolves this list's target Proxy interface name.
func (l RouteList) RouteIface() string {
	if l.Interface != "" {
		return l.Interface
	}
	return "Proxy0"
}

// xrayTagRe is the shape of an XTLS/Xray-core release tag: vMAJOR.MINOR
// .PATCH (upstream uses calendar-ish v26.9.8). Kept loose on the
// numbers; it only needs to reject obvious junk before it reaches a
// download URL.
var xrayTagRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// ValidXrayCoreTag reports whether s is an acceptable XrayCoreTag: empty
// (the default pin) or a "vN.N.N" release tag.
func ValidXrayCoreTag(s string) bool {
	return s == "" || xrayTagRe.MatchString(s)
}

// ValidXrayCoreFlavor reports whether s is an acceptable XrayCoreFlavor:
// empty, "full", "lite" or "superlite".
func ValidXrayCoreFlavor(s string) bool {
	return s == "" || s == "full" || s == "lite" || s == "superlite"
}

// Default returns a fresh Config with no profiles configured yet, ready to
// be filled in by `keenetic-xray setup` or postinst-setup. Proxy0 is on
// by default (the daemon only actually configures it when ndmc is present
// and profiles exist); `install.sh --no-proxy0` / `keenetic-xray proxy0
// off` turn it back off.
func Default() *Config {
	return &Config{
		SchemaVersion: CurrentSchemaVersion,
		Variant:       VariantFull,
		PrimaryIndex:  -1,
		BackupIndex:   -1,
		Failover:      DefaultFailoverConfig(),
		Agent:         AgentConfig{Enabled: false},
		Proxy0:        Proxy0Config{Enabled: true},
	}
}

// Load reads config.json from path. A missing file is not an error — it
// returns Default() so callers (status, doctor, the setup wizard) can
// treat "not configured yet" as ordinary state instead of special-casing
// os.IsNotExist everywhere.
func Load(path string) (*Config, error) {
	data, info, err := readWithInfo(path)
	if os.IsNotExist(err) {
		cfg := Default()
		cfg.loaded = loadedFile{path: absPath(path)}
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	cfg := Default()
	cfg.loaded = sawFile(path, info)
	cfg.SchemaVersion = 0 // Default() sets nothing; a file without the field is v0
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if cfg.SchemaVersion > CurrentSchemaVersion {
		return nil, fmt.Errorf("%s: schema_version %d is newer than this build understands (%d) -- update keenetic-xray",
			path, cfg.SchemaVersion, CurrentSchemaVersion)
	}
	migrateConfig(cfg)
	return cfg, nil
}

// migrateConfig brings a config loaded from an older schema forward,
// field by field, then stamps CurrentSchemaVersion. Each step is
// idempotent -- running it on an already-current config is a no-op.
func migrateConfig(c *Config) {
	// v0 -> v1: schema_version introduced; no shape change, just the stamp.
	// (Future migrations: `if c.SchemaVersion < 2 { ... }`, in order.)
	c.SchemaVersion = CurrentSchemaVersion
}

// loadedFile is a config file as one reader saw it: which file it was, and
// what was in it as far as that shows from outside. Plain values, so that two
// configs read from one file that nobody touched in between are still equal.
type loadedFile struct {
	path     string // absolute; "" for a config that was not read from a file
	exists   bool   // false: there was no file at path
	dev, ino uint64 // which file; 0 where the system does not say (see fileID)
	size     int64
	modNano  int64
}

func sawFile(path string, info os.FileInfo) loadedFile {
	dev, ino := fileID(info)
	return loadedFile{path: absPath(path), exists: true, dev: dev, ino: ino, size: info.Size(), modNano: info.ModTime().UnixNano()}
}

// ErrChangedMeanwhile is Save's refusal to replace a config file that another
// command has changed since this one read it.
var ErrChangedMeanwhile = errors.New("config.json was changed by another command after this one read it: nothing is written, run the command again")

// LockPath is a lock that a change of several files is made under, so that two
// of the same command do not take turns at them: the lock Save itself takes,
// on a name of its own (path + ".lock"). Not for path == the config's: Save
// takes that one, and would wait for the caller.
//
// Unlike Save, it does not go on without the lock where the lock file cannot
// be made: Save still has its look at the file to go by, and a caller of this
// has the lock alone.
func LockPath(path string) (unlock func(), err error) { return lockPath(path) }

// errLockBusy: somebody has held the lock for all of lockWait.
var errLockBusy = errors.New("config.json is being written by another command")

// How long Save waits for another save to be through, and how often it looks.
// A save holds the lock for the time of one write.
const (
	lockWait = 5 * time.Second
	lockPoll = 20 * time.Millisecond
)

func absPath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

// readWithInfo reads the file at path, and says what that very file looks
// like: both from one descriptor, so that a save in between cannot give the
// contents of one file and the looks of another.
func readWithInfo(path string) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(f)
	return data, info, err
}

// changedSince reports whether the file at seen.path is another one than seen,
// or has been written to since: Save replaces the file, and an editor may
// write into it.
func changedSince(seen loadedFile) bool {
	info, err := os.Stat(seen.path)
	switch {
	case os.IsNotExist(err):
		// Gone is not "saved by somebody else": there is nothing there for a
		// save to undo, and the copy in memory is the only one left. A program
		// that keeps its config (the bot) had every save refused from then on.
		return false
	case err != nil:
		return false // cannot tell; the write below will say what is wrong
	}
	return sawFile(seen.path, info) != seen
}

// IsFile reports whether c is what the file at path holds as far as Save can
// tell: read from it or saved to it, and the file neither replaced nor written
// to since. A program that keeps a config for longer than one command asks
// this before it changes its copy, and reads the file again when it is not.
func (c *Config) IsFile(path string) bool {
	return c.loaded.path == absPath(path) && !changedSince(c.loaded)
}

// Save writes the config as indented JSON to path with 0600 permissions
// (it may hold a subscription URL and WG keys). The write is atomic:
// data goes to a temp file in the same directory, then os.Rename swaps it
// in -- so a power loss on a router mid-write leaves the old config
// intact instead of a truncated one the daemon can't parse.
//
// Every command that changes the config reads it, changes its copy and saves
// the copy whole; the CLI, the bot's handler and the daemon's own jobs each
// have one. Two of them at once used to mean that the later save undid the
// earlier one without a word: a profile added over SSH was gone after the
// next tap in the bot. So a config that Load read from path is only written
// back over the file it was read from: if the file has been replaced or
// written to since, Save returns ErrChangedMeanwhile and leaves it alone.
// The look and the replacement happen under a lock, so that two saves cannot
// both find the file as they left it. A config that was not read from path --
// a new one, or one read elsewhere -- is written as before.
func (c *Config) Save(path string) error {
	if err := c.validateForSave(path); err != nil {
		return fmt.Errorf("refusing to save invalid config: %w", err)
	}
	c.SchemaVersion = CurrentSchemaVersion // whatever it was loaded as, it's current now
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding config: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("creating config directory: %w", err)
		}
	}

	unlock, err := lockFile(path)
	if err != nil {
		return err
	}
	defer unlock()
	abs := absPath(path)
	if c.loaded.path == abs && changedSince(c.loaded) {
		return ErrChangedMeanwhile
	}

	tmp, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return fmt.Errorf("creating temp config: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful Rename

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing temp config: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("fsync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing temp config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing config: %w", err)
	}
	// What this config is the contents of now, for its next save. Still under
	// the lock: nobody has replaced the file since the rename.
	if info, err := os.Stat(path); err == nil {
		c.loaded = sawFile(path, info)
	}
	return nil
}

// Validate checks internal consistency: known variant, in-range profile
// indices, and that every profile is individually valid.
func (c *Config) Validate() error {
	return c.validate(nil)
}

func (c *Config) validate(keep inactiveProfiles) error {
	switch c.Variant {
	case VariantMini, VariantFull:
	default:
		return fmt.Errorf("unknown variant %q", c.Variant)
	}
	if c.PrimaryIndex < -1 || c.PrimaryIndex >= len(c.Profiles) {
		return fmt.Errorf("primary_index %d out of range (-1 for unset, or 0..%d)", c.PrimaryIndex, len(c.Profiles)-1)
	}
	if c.BackupIndex < -1 || c.BackupIndex >= len(c.Profiles) {
		return fmt.Errorf("backup_index %d out of range (-1 for unset, or 0..%d)", c.BackupIndex, len(c.Profiles)-1)
	}
	for i, p := range c.Profiles {
		if err := p.Validate(); err != nil {
			if i != c.PrimaryIndex && i != c.BackupIndex && keep.take(p) {
				continue
			}
			return fmt.Errorf("profile %d (%s): %w", i, p.Remark, err)
		}
	}
	switch c.Proxy0.Protocol {
	case "", "socks5", "http":
	default:
		return fmt.Errorf("proxy0.protocol %q: want socks5 or http", c.Proxy0.Protocol)
	}
	if !ValidProxyIface(c.Proxy0.Interface) {
		return fmt.Errorf("proxy0.interface %q: want a name like Proxy0 or Proxy1", c.Proxy0.Interface)
	}
	if v := c.Proxy0.MSSClamp; v > 0 && (v < 1200 || v > 1452) {
		return fmt.Errorf("proxy0.mss_clamp %d out of range (1200..1452, 0 for default, negative to disable)", v)
	}
	if !ValidXrayCoreTag(c.XrayCoreTag) {
		return fmt.Errorf("xray_core_tag %q: want a release tag like v26.9.8", c.XrayCoreTag)
	}
	if !ValidXrayCoreFlavor(c.XrayCoreFlavor) {
		return fmt.Errorf("xray_core_flavor %q: want \"full\", \"lite\" or \"superlite\" (or empty)", c.XrayCoreFlavor)
	}
	if err := c.Routing.Validate(); err != nil {
		return err
	}
	if !ValidXHTTPMode(c.XHTTPMode) {
		return fmt.Errorf("xhttp_mode %q: want auto|packet-up|stream-up|stream-one", c.XHTTPMode)
	}
	if m := c.Failover.QualitySweepMinutes; m != 0 && (m < 15 || m > 1440) {
		return fmt.Errorf("failover.quality_sweep_minutes %d out of range (0 to disable, or 15..1440)", m)
	}
	if h := c.SubscriptionRefreshHours; h < 0 || h > MaxSubscriptionRefreshHours {
		return fmt.Errorf("subscription_refresh_hours %d out of range (0 for the default %d, or 1..%d)", h, DefaultSubscriptionRefreshHours, MaxSubscriptionRefreshHours)
	}
	if err := c.WGTransport.validate(); err != nil {
		return err
	}
	if err := c.TunTransport.validate(); err != nil {
		return err
	}
	if err := c.DNS.validate(); err != nil {
		return err
	}
	if err := c.validatePorts(); err != nil {
		return err
	}
	return nil
}

// validatePorts checks the production SOCKS/HTTP ports against range and
// against every other fixed TCP port this project derives from the same
// config -- CFG-02: setPorts (the bot handler) used to only check the
// 1-65535 range and that SOCKS != HTTP, with no idea that e.g. the naive
// sidecars or the adaptive-routing inbound could land on the exact same
// port (a real, reachable collision: HTTP=11082 against a naive
// production sidecar at the default pretest_port=11080). Living in
// Validate() rather than only in setPorts means every writer --
// setup/setup_edit's own prompts, the bot, any future one -- gets this
// for free through Save(), rather than each needing to remember to call
// a separate check.
//
// WGTransport's port is deliberately excluded: it's UDP-only, and a UDP
// port can't actually collide with a TCP SOCKS/HTTP listener at the OS
// level -- flagging that pair would be a false positive.
func (c *Config) validatePorts() error {
	if c.Failover.SOCKSDisabled && c.Failover.HTTPDisabled {
		return fmt.Errorf("at least one of SOCKS5 and HTTP must stay enabled for tunnel checks")
	}
	if c.Proxy0.Enabled && c.Proxy0Port() == 0 {
		return fmt.Errorf("%s requires an enabled %s inbound", c.Proxy0.IfaceName(), c.Proxy0.ProtoName())
	}
	for name, v := range map[string]int{
		"failover.socks_port":   c.Failover.SOCKSPort,
		"failover.http_port":    c.Failover.HTTPPort,
		"failover.pretest_port": c.Failover.PretestPort,
	} {
		if v < 1 || v > 65535 {
			return fmt.Errorf("%s %d out of range (1-65535)", name, v)
		}
	}
	if c.Failover.SOCKSPort == c.Failover.HTTPPort {
		return fmt.Errorf("failover.socks_port and failover.http_port must differ (both %d)", c.Failover.SOCKSPort)
	}

	type namedPort struct {
		port int
		name string
	}
	reserved := []namedPort{
		{c.Failover.PretestPort, "pretest"},
		{c.Failover.PretestPort + 2, "naive production sidecar"},
		{c.Failover.PretestPort + 3, "naive pretest sidecar"},
	}
	if c.AdaptiveRoute.Enabled {
		reserved = append(reserved, namedPort{c.AdaptiveRoute.EffectivePort(), "adaptive routing"})
	}
	for _, candidate := range []namedPort{
		{c.Failover.SOCKSPort, "failover.socks_port"},
		{c.Failover.HTTPPort, "failover.http_port"},
	} {
		for _, r := range reserved {
			if candidate.port == r.port {
				return fmt.Errorf("%s=%d conflicts with this project's own %s port", candidate.name, candidate.port, r.name)
			}
		}
	}
	return nil
}

func (w WGTransportConfig) validate() error {
	if w.Iface != "" && !ValidWGIface(w.Iface) {
		return fmt.Errorf("wg_transport.iface %q: want a name like Wireguard4", w.Iface)
	}
	if w.Port != 0 && (w.Port < 1 || w.Port > 65535) {
		return fmt.Errorf("wg_transport.port %d out of range", w.Port)
	}
	if w.Addr != "" {
		if ip := net.ParseIP(w.Addr); ip == nil || ip.To4() == nil {
			return fmt.Errorf("wg_transport.addr %q: want an IPv4 address", w.Addr)
		}
	}
	if w.MTU != 0 && (w.MTU < 1280 || w.MTU > 1420) {
		return fmt.Errorf("wg_transport.mtu %d out of range (1280..1420)", w.MTU)
	}
	for name, k := range map[string]string{
		"xray_secret_key":     w.XraySecretKey,
		"xray_public_key":     w.XrayPublicKey,
		"keenetic_public_key": w.KeeneticPublicKey,
		"psk":                 w.PSK,
	} {
		if k != "" && !ValidWGKey(k) {
			return fmt.Errorf("wg_transport.%s is not a valid 32-byte base64 key", name)
		}
	}
	return nil
}

func (t TunTransportConfig) validate() error {
	if t.Iface != "" && !ValidTunIface(t.Iface) {
		return fmt.Errorf("tun_transport.iface %q: want a name like OpkgTun0", t.Iface)
	}
	if t.Addr != "" {
		if ip := net.ParseIP(t.Addr); ip == nil || ip.To4() == nil {
			return fmt.Errorf("tun_transport.addr %q: want an IPv4 address", t.Addr)
		}
	}
	if t.MTU != 0 && (t.MTU < 1280 || t.MTU > 1500) {
		return fmt.Errorf("tun_transport.mtu %d out of range (1280..1500)", t.MTU)
	}
	return nil
}

// The generator omits an inbound when passed zero.
func (f FailoverConfig) SOCKSInbound() int {
	if f.SOCKSDisabled {
		return 0
	}
	return f.SOCKSPort
}

func (f FailoverConfig) HTTPInbound() int {
	if f.HTTPDisabled {
		return 0
	}
	return f.HTTPPort
}

// LocalProxy is the live tunnel endpoint for probes and downloads. Isolated
// pretests have their own short-lived SOCKS proxy on a separate port.
func (f FailoverConfig) LocalProxy() *url.URL {
	if p := f.SOCKSInbound(); p > 0 {
		return &url.URL{Scheme: "socks5h", Host: fmt.Sprintf("127.0.0.1:%d", p)}
	}
	if p := f.HTTPInbound(); p > 0 {
		return &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", p)}
	}
	return nil
}

// Proxy0Port is the port for Proxy0.Protocol, or zero when disabled.
func (c *Config) Proxy0Port() int {
	if c.Proxy0.Protocol == "http" {
		return c.Failover.HTTPInbound()
	}
	return c.Failover.SOCKSInbound()
}

// Primary returns the currently-selected primary profile, or nil if unset.
func (c *Config) Primary() *Profile { return c.profileAt(c.PrimaryIndex) }

// Backup returns the currently-selected backup profile, or nil if unset.
func (c *Config) Backup() *Profile { return c.profileAt(c.BackupIndex) }

func (c *Config) profileAt(i int) *Profile {
	if i < 0 || i >= len(c.Profiles) {
		return nil
	}
	return &c.Profiles[i]
}

// UpsertProfile ensures p is in c.Profiles -- updating the existing entry
// if one already matches by identity (Profile.ImportKey: connection
// fingerprint, deliberately not UUID -- a provider that issues a fresh
// UUID/REALITY credential per link (e.g. a shared subscription and a
// per-slot 🔗 Источники link both naming the same physical endpoint) must
// not fork one server into two pool entries), appending otherwise -- and
// returns its index either way. Shared by the bot's per-slot source flow
// and subscription refresh's independent-slot preservation, so a profile
// from one source is never silently duplicated by another.
func (c *Config) UpsertProfile(p Profile) int {
	key := p.ImportKey()
	for i, e := range c.Profiles {
		if e.ImportKey() == key {
			c.Profiles[i] = p
			return i
		}
	}
	c.Profiles = append(c.Profiles, p)
	return len(c.Profiles) - 1
}

// IndependentSlots snapshots the primary/backup profile of any slot fed
// by its own SlotSource, so a caller about to wholesale-replace Profiles
// (a subscription refresh) can restore that slot afterward -- otherwise
// refreshing the *shared* Subscription silently discards a slot that
// subscription had nothing to do with.
type IndependentSlots struct {
	Primary *Profile
	Backup  *Profile
}

// SnapshotIndependentSlots captures the current primary/backup profile
// for each slot that has its own PrimarySource/BackupSource. Call this
// before replacing c.Profiles.
func (c *Config) SnapshotIndependentSlots() IndependentSlots {
	var s IndependentSlots
	if c.PrimarySource != nil {
		if p := c.Primary(); p != nil {
			cp := *p
			s.Primary = &cp
		}
	}
	if c.BackupSource != nil {
		if p := c.Backup(); p != nil {
			cp := *p
			s.Backup = &cp
		}
	}
	return s
}

// Restore re-adds each captured slot's profile to c.Profiles (via
// UpsertProfile, so an identical entry the fresh fetch already carries
// isn't duplicated) and repoints the corresponding index at it,
// overriding whatever the caller derived from the fresh fetch. Call
// after replacing c.Profiles and setting Primary/BackupIndex from a
// refresh -- an independent source always wins over a shared
// subscription's own remark-match for the same slot.
func (s IndependentSlots) Restore(c *Config) {
	if s.Primary != nil {
		c.PrimaryIndex = c.UpsertProfile(*s.Primary)
	}
	if s.Backup != nil {
		c.BackupIndex = c.UpsertProfile(*s.Backup)
	}
}

// Clone returns a copy of c that shares no memory with it. `*dst = *src` does:
// the two then have one Profiles array between them, and the same Subscription
// and slot sources behind their pointers, so that a write to either config --
// UpsertProfile replacing a profile in place, for one -- is a write to both.
//
// Through JSON, like Redacted: a Config is what its file says, and this way a
// field added later is copied without anyone having to think of it.
func (c *Config) Clone() *Config {
	var d Config
	b, err := json.Marshal(c)
	if err == nil {
		err = json.Unmarshal(b, &d)
	}
	if err != nil {
		d = *c // a Config always makes it to JSON and back; if not, what callers did before
	}
	// A copy of what was read from the file is still that: saved, it must not
	// go over somebody else's change any more than the original would.
	d.loaded = c.loaded
	return &d
}

// Redacted returns a deep copy of c with every credential / token /
// secret-carrying URL masked -- safe to drop into a diagnostic bundle
// or paste into a chat. Kept: server addresses, ports, SNI, transport
// tuning, failover knobs (all needed to debug). Masked: VLESS UUIDs,
// REALITY public-key/short-id, naive user/password, subscription &
// slot-source URLs, WG key material, and the path of any DoH URL (can
// carry a client token).
func (c *Config) Redacted() *Config {
	b, err := json.Marshal(c)
	if err != nil {
		return &Config{}
	}
	var d Config
	if err := json.Unmarshal(b, &d); err != nil {
		return &Config{}
	}

	mask := func(s string) string {
		if s == "" {
			return ""
		}
		return "<redacted>"
	}
	for i := range d.Profiles {
		p := &d.Profiles[i]
		p.UUID = mask(p.UUID)
		p.PublicKey = mask(p.PublicKey)
		p.ShortID = mask(p.ShortID)
		p.User = mask(p.User)
		p.Password = mask(p.Password)
		if p.AWG != nil {
			p.AWG.PrivateKey = mask(p.AWG.PrivateKey)
			p.AWG.PeerPublicKey = mask(p.AWG.PeerPublicKey)
			p.AWG.PresharedKey = mask(p.AWG.PresharedKey)
			p.AWG.HeaderProtectionKey = mask(p.AWG.HeaderProtectionKey)
		}
	}
	if d.Subscription != nil {
		d.Subscription.URL = mask(d.Subscription.URL)
	}
	if d.PrimarySource != nil {
		d.PrimarySource.URL = mask(d.PrimarySource.URL)
	}
	if d.BackupSource != nil {
		d.BackupSource.URL = mask(d.BackupSource.URL)
	}
	d.WGTransport.XraySecretKey = mask(d.WGTransport.XraySecretKey)
	d.WGTransport.XrayPublicKey = mask(d.WGTransport.XrayPublicKey)
	d.WGTransport.KeeneticPublicKey = mask(d.WGTransport.KeeneticPublicKey)
	d.WGTransport.PSK = mask(d.WGTransport.PSK)
	d.RCI.Token = mask(d.RCI.Token)
	for i := range d.DNS.DoH {
		d.DNS.DoH[i].URL = redactURLPath(d.DNS.DoH[i].URL)
	}
	return &d
}

// Secrets lists the values of c that give access to something: a server, the
// router's own API, the WireGuard link. Whatever carries text off the router
// -- a command's answer to the chat, an error -- takes them out of it, since a
// failed command tends to echo its arguments. Longest first, so that one secret
// that is part of another does not leave the rest of that one behind.
//
// Not every field Redacted masks is here: a public key, a short id and a user
// name are hidden there to keep a bundle anonymous, but open no door, and a
// short one of them cut out of every answer would only garble it. For the same
// reason a secret under minSecretLen characters is left alone.
func (c *Config) Secrets() []string {
	var out []string
	add := func(vals ...string) {
		for _, v := range vals {
			if len(v) >= minSecretLen && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		add(p.UUID, p.Password)
		if p.AWG != nil {
			add(p.AWG.PrivateKey, p.AWG.PresharedKey, p.AWG.HeaderProtectionKey)
		}
	}
	add(c.WGTransport.XraySecretKey, c.WGTransport.PSK, c.RCI.Token)
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// minSecretLen is the shortest value Secrets reports: anything shorter is
// found in ordinary words, and to cut it out of a text is to cut the text up.
const minSecretLen = 4

// RedactURL is redactURLPath for callers outside this package: it keeps
// scheme://host and hides the path and query, where a subscription or DoH
// URL carries its token.
func RedactURL(u string) string { return redactURLPath(u) }

// redactURLPath keeps scheme://host of a URL but replaces the path and
// query with "/<redacted>" -- a DoH URL's path segment is often a
// per-client token. A name and a password before the host go as well:
// `https://user:pass@host/sub` used to keep both. Where there is no host to
// keep, nothing of what follows the scheme is.
func redactURLPath(u string) string {
	scheme := ""
	rest := u
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme = rest[:i+3]
		rest = rest[i+3:]
	}
	host := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host = rest[:i]
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if host == "" {
		if rest == "" {
			return u
		}
		return scheme + "<redacted>"
	}
	return scheme + host + "/<redacted>"
}
