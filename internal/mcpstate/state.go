// Package mcpstate is the on-disk contract between the router agent and
// the optional MCP process. Only the bearer digest crosses the command queue.
package mcpstate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
)

type Settings struct {
	Enabled   bool
	Port      int
	Allow     []string
	Host      string
	LAN       string
	Published bool
	Restart   uint64
	Digest    string
}

func (s Settings) Addr() string { return "127.0.0.1:" + strconv.Itoa(s.Port) }
func (s Settings) URL() string {
	if s.Host != "" {
		return "https://" + s.Host + "/mcp"
	}
	if s.LAN != "" {
		return "https://" + s.LAN + "/mcp"
	}
	return "http://" + s.Addr() + "/mcp"
}

func Token() string {
	var key [32]byte
	rand.Read(key[:])
	return base64.RawURLEncoding.EncodeToString(key[:])
}
func Hash(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }

var hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func ValidHost(h string) bool { return len(h) <= 253 && hostName.MatchString(h) }
func ValidLAN(h string) bool {
	if h == "" {
		return false
	}
	host := h
	if strings.Contains(h, ":") {
		x, port, e := net.SplitHostPort(h)
		n, err := strconv.Atoi(port)
		if e != nil || err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
		host = x
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		return ip.Is4() && ip.IsPrivate()
	}
	return ValidHost(host)
}
func (s Settings) Validate() error {
	if s.Port < 1024 || s.Port > 65535 {
		return errors.New("порт от 1024 до 65535")
	}
	if s.Host != "" && !ValidHost(s.Host) {
		return errors.New("нужно доменное имя без схемы, пути и порта")
	}
	if s.LAN != "" && (!ValidLAN(s.LAN) || s.LAN == s.Host) {
		return errors.New("нужен отдельный локальный домен или частный IPv4 с необязательным портом")
	}
	if s.Published && s.Host == "" {
		return errors.New("нет домена публикации")
	}
	if len(s.Allow) < 1 || len(s.Allow) > 32 {
		return errors.New("укажите 1–32 адреса IP или сети CIDR")
	}
	for _, a := range s.Allow {
		if _, ok := prefix(a); !ok {
			return errors.New("некорректный IP или CIDR")
		}
	}
	if s.Digest != "" || s.Enabled {
		if b, err := hex.DecodeString(s.Digest); err != nil || len(b) != 32 {
			return errors.New("сначала создайте токен")
		}
	}
	return nil
}
func prefix(a string) (netip.Prefix, bool) {
	if ip, err := netip.ParseAddr(a); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	p, err := netip.ParsePrefix(a)
	return p, err == nil && !p.Addr().Is4In6() && p == p.Masked()
}
func (s Settings) Allows(ip netip.Addr) bool {
	for _, a := range s.Allow {
		if p, ok := prefix(a); ok && p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

type Dir string

func For(config string) Dir           { return Dir(filepath.Join(filepath.Dir(config), "mcp")) }
func (d Dir) Path(name string) string { return filepath.Join(string(d), name) }
func (d Dir) Save(name string, v any) error {
	if err := os.MkdirAll(string(d), 0700); err != nil {
		return err
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return atomicfile.Write(d.Path(name), b, 0600)
}
func (d Dir) Read(name string, v any) error {
	b, e := os.ReadFile(d.Path(name))
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func (d Dir) Load() (Settings, error) {
	var s Settings
	if e := d.Read("settings.json", &s); e != nil {
		if errors.Is(e, os.ErrNotExist) {
			return Settings{Port: 18787, Allow: []string{"127.0.0.1"}}, nil
		}
		return Settings{}, errors.New("не читаются настройки MCP")
	}
	return s, s.Validate()
}

type Request struct {
	ID, Tool, Hash, Binding string
	Until                   int64
}

func (d Dir) Pending() (q Request, ok bool) {
	ok = d.Read("request", &q) == nil && q.Until > time.Now().Unix()
	return q, ok
}

// Control accepts no raw token and never returns a digest.
func (d Dir) Control(ctx context.Context, args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("нужна команда MCP")
	}
	s, err := d.Load()
	if err != nil {
		return "", err
	}
	op := args[0]
	if s.Published && (op == "port" || op == "https") {
		return "", errors.New("сначала снимите публикацию командой unpublish")
	}
	val := ""
	if len(args) > 1 {
		val = args[1]
	}
	switch op {
	case "restart":
		if !s.Enabled {
			return "", errors.New("MCP выключен")
		}
		s.Restart++
	case "verify":
		if len(args) != 4 || !s.Enabled || s.Digest != val || s.Host != args[2] || s.LAN != args[3] {
			return "", errors.New("проверьте состояние, домен и токен на роутере")
		}
		return "verified", nil
	case "publish", "unpublish":
		return d.publish(ctx, s, op == "publish", ndmc)
	case "lan":
		s.LAN = strings.ToLower(val)
		if val == "off" {
			s.LAN = ""
		} else if val == "" {
			return "", errors.New("нужен локальный HTTPS-адрес")
		}
	case "on":
		s.Enabled = true
	case "off":
		s.Enabled = false
	case "revoke":
		s.Enabled = false
		s.Digest = ""
	case "token":
		if val == "" {
			return "", errors.New("нет хеша")
		}
		s.Digest = val
	case "port":
		s.Port, _ = strconv.Atoi(val)
	case "allow":
		s.Allow = args[1:]
	case "https":
		s.Host = strings.ToLower(val)
		if val == "off" {
			s.Host = ""
		} else if val == "" {
			return "", errors.New("нужен домен")
		}
	case "approve":
		q, ok := d.Pending()
		if !s.Enabled || !ok || q.ID != val || q.Binding != s.Digest {
			return "", errors.New("заявка недействительна или истекла")
		}
		if err := d.Save("approved", q); err != nil {
			return "", err
		}
		return "Разрешён один повтор идентичного вызова " + q.Tool, nil
	case "status":
	case "test":
		if len(args) > 1 && (len(args) != 4 || args[1] != s.Digest || args[2] != s.Host || args[3] != s.LAN) {
			return "", errors.New("настройки сервера и роутера различаются")
		}
		if !s.Enabled {
			return "", errors.New("MCP выключен")
		}
		if err := s.Probe(ctx); err != nil {
			return "", err
		}
		return "Локальный MCP доступен, требуется Bearer", nil
	default:
		return "", errors.New("неизвестная команда MCP")
	}
	if err := s.Validate(); err != nil {
		return "", err
	}
	if op != "status" {
		if err := d.Save("settings.json", s); err != nil {
			return "", err
		}
		for _, n := range []string{"request", "approved"} {
			_ = os.Remove(d.Path(n))
		}
		if op == "token" || op == "revoke" {
			_ = os.Remove(d.Path("local-token"))
		}
		if !s.Enabled && s.Published {
			return d.publish(ctx, s, false, ndmc)
		}
	}
	state := "выключен"
	if s.Enabled {
		state = "включён"
	}
	text := fmt.Sprintf("MCP %s\n%s\nЛокальный порт %d\nРазрешены %s\nТокен задан %t", state, s.URL(), s.Port, strings.Join(s.Allow, ", "), s.Digest != "")
	if q, ok := d.Pending(); ok && q.Binding == s.Digest {
		text += fmt.Sprintf("\nЗапрос %s · %s\nSHA-256 %s", q.ID, q.Tool, q.Hash)
	}
	if s.LAN != "" && s.Host != "" {
		text += "\nLAN https://" + s.LAN + "/mcp"
	}
	if s.Published {
		text += "\nПубликация KeenDNS/CrazeDNS настроена"
	}
	if _, e := os.Stat(d.Path("pending")); e == nil {
		text += "\nОжидается подтверждение или откат"
	}
	return text, nil
}
