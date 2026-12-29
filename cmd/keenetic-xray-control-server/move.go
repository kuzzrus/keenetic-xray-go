package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
	"golang.org/x/crypto/acme/autocert"
)

// This file is about moving the server to another machine: what the copy of its
// settings consists of, and what a server does with one. The bot hands it out and
// takes it in (botcontrol/telegram_copy.go).

const (
	copyFormat  = "keenetic-xray-control-server-settings"
	copyVersion = 1
	copyNote    = "Копия настроек сервера бота keenetic-xray. Внутри ключи роутеров: никому её не передавайте. Чтобы восстановить, пришлите этот файл боту на новом сервере."
)

// serverCopy is that file. The routers find their server by its address and know it by
// a certificate, and it knows them by their tokens: one that has all of these is the
// same server to them. The token of the bot is left out, since the new server has it
// already, or the file would not get there.
type serverCopy struct {
	Note           string                             `json:"note"`
	Format         string                             `json:"format"`
	Version        int                                `json:"version"`
	Created        time.Time                          `json:"created"`
	Server         string                             `json:"server"` // the version of the one that has made it
	ListenAddr     string                             `json:"listen_addr"`
	PublicURL      string                             `json:"public_url"`
	Domain         string                             `json:"domain,omitempty"`
	AllowedChatIDs []int64                            `json:"allowed_chat_ids"`
	Routers        map[string]botcontrol.RouterRecord `json:"routers"`
	Dials          map[string]string                  `json:"dials,omitempty"` // the address that each of them has for the server, host:port, as far as known
	Cert           string                             `json:"cert"`            // self-signed, known by its fingerprint
	Key            string                             `json:"key"`
	DomainCert     string                             `json:"domain_cert,omitempty"` // as autocert keeps it, with its key
}

func readCopy(file []byte) (*serverCopy, error) {
	c := &serverCopy{}
	err := json.Unmarshal(file, c)
	switch {
	case !bytes.Contains(file, []byte(copyFormat)):
		return nil, botcontrol.ErrNotACopy
	case err != nil:
		return nil, fmt.Errorf("файл повреждён (%w)", err)
	case c.Version > copyVersion:
		return nil, fmt.Errorf("её сделал сервер новее этого (%s), сначала обнови этот", c.Server)
	}
	for id, r := range c.Routers {
		if !botcontrol.ValidRouterID(id) || r.Token == "" {
			return nil, fmt.Errorf("файл повреждён (роутер %q)", id)
		}
	}
	if hostOf(c.PublicURL) == "" {
		return nil, fmt.Errorf("в ней нет адреса сервера (%q)", c.PublicURL)
	}
	if _, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key)); err != nil {
		return nil, fmt.Errorf("файл повреждён (сертификат: %w)", err)
	}
	return c, nil
}

// mover is botcontrol.SettingsCopy for this server.
type mover struct {
	configPath string
	cfg        settings // what this process runs with
	store      *botcontrol.Store
	notePath   string // see takeNote
	restart    func()

	mu sync.Mutex // one restore at a time
}

func (m *mover) Make(ctx context.Context) ([]byte, error) {
	c := serverCopy{
		Note: copyNote, Format: copyFormat, Version: copyVersion, Created: time.Now().UTC().Truncate(time.Second), Server: version.Version,
		ListenAddr: m.cfg.ListenAddr, PublicURL: m.url(), Domain: m.cfg.Domain,
		AllowedChatIDs: m.cfg.AllowedChatIDs, Routers: map[string]botcontrol.RouterRecord{}, Dials: map[string]string{},
	}
	if c.Domain != "" && normalizeDomain(hostOf(c.PublicURL)) != c.Domain { // public_url may be left out
		c.PublicURL = "https://" + net.JoinHostPort(c.Domain, listenPort(c.ListenAddr))
	}
	for _, r := range m.store.Routers() {
		if token, ok := m.store.TokenFor(r.ID); ok {
			c.Routers[r.ID] = botcontrol.RouterRecord{Token: token, Name: r.Name, AddedAt: r.AddedAt}
			if r.Dials != "" {
				c.Dials[r.ID] = r.Dials
			}
		}
	}
	cert, err := os.ReadFile(m.cfg.CertPath)
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(m.cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	c.Cert, c.Key = string(cert), string(key)
	if m.cfg.Domain != "" {
		// Without it, the new server has one issued, once the domain leads there.
		data, _ := autocert.DirCache(m.cfg.AutocertCacheDir).Get(ctx, m.cfg.Domain)
		c.DomainCert = string(data)
	}
	file, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	_, err = readCopy(file) // now is the time to find out that it is no good
	return file, err
}

// url is where the routers of this server look for it.
func (m *mover) url() string { return botcontrol.RouterURL(m.cfg.PublicURL, m.cfg.ListenAddr) }

// move is what a copy makes of this server.
type move struct {
	from  *serverCopy
	adopt []string // the routers that are new here
	// whole is whether this server takes the place of the one in the copy, address and
	// certificates included. One that routers have connected to does not: they
	// would lose it.
	whole bool
	same  bool     // there is nothing to do
	was   settings // what it is to run with now, by the file on disk
	next  settings // and after the restore
	known bool     // its self-signed certificate is, or will be, the one in the copy
	chats []string // those that get access to the bot
}

func (m *mover) plan(file []byte) (*move, error) {
	c, err := readCopy(file)
	if err != nil {
		return nil, err
	}
	was, err := loadSettings(m.configPath) // setup may have changed it since the start
	if err != nil {
		return nil, err
	}
	p := &move{from: c, adopt: m.store.Adoptable(c.Routers), was: was, next: was}
	cert, _ := os.ReadFile(was.CertPath)
	p.known = string(cert) == c.Cert
	p.whole = !slices.ContainsFunc(m.store.Routers(), func(r botcontrol.RouterInfo) bool { return !r.LastPollAt.IsZero() })
	p.same = len(p.adopt) == 0
	if !p.whole {
		return p, nil
	}

	// The address moves along if it is a name. An IP address stays with its machine,
	// which may be this one, installed anew.
	host := hostOf(c.PublicURL)
	name := net.ParseIP(host) == nil
	if name || ownIP(was, host) {
		port := listenPort(c.ListenAddr)
		if port != listenPort(was.ListenAddr) {
			host, _, _ := net.SplitHostPort(was.ListenAddr)
			p.next.ListenAddr = net.JoinHostPort(host, port)
		}
		if port != listenPort(m.cfg.ListenAddr) { // that one is this process
			l, err := net.Listen("tcp", p.next.ListenAddr)
			if err != nil {
				return nil, fmt.Errorf("роутеры из неё подключаются к порту %s, а здесь его занять нельзя (%w)", port, err)
			}
			l.Close()
		}
		switch {
		case name:
			p.next.Domain, p.next.PublicURL = normalizeDomain(c.Domain), c.PublicURL
		case was.Domain == "":
			p.next.PublicURL = c.PublicURL
		case p.next.ListenAddr != was.ListenAddr: // it has got a domain, and keeps it
			p.next.PublicURL = "https://" + net.JoinHostPort(was.Domain, port)
		}
	}
	for _, id := range c.AllowedChatIDs {
		if !slices.Contains(p.next.AllowedChatIDs, id) {
			p.next.AllowedChatIDs = append(slices.Clip(p.next.AllowedChatIDs), id)
			p.chats = append(p.chats, strconv.FormatInt(id, 10))
		}
	}
	if err := p.next.validate(); err != nil {
		return nil, fmt.Errorf("файл повреждён (%w)", err)
	}
	p.same = p.same && p.known && p.next.Domain == was.Domain && p.next.PublicURL == was.PublicURL &&
		p.next.ListenAddr == was.ListenAddr && len(p.chats) == 0
	p.known = true
	return p, nil
}

// ownIP reports whether host is an IP address of the machine that a server with cfg
// runs on, as far as that can be told.
func ownIP(cfg settings, host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && (ip.Equal(net.ParseIP(hostOf(cfg.PublicURL))) || ip.Equal(net.ParseIP(hostOf(botcontrol.RouterURL("", cfg.ListenAddr)))))
}

// lost returns those of the routers that will not come by themselves, once the A
// record is right: they look for another address, or know the server by a certificate
// that this one does not have.
func (p *move) lost(ids []string) []string {
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool {
		address := p.from.Dials[id]
		if address == "" { // it has never connected, so it has what the bot gives out
			address = addressOf(p.from.PublicURL)
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil { // the port of https is left out
			host, port = strings.Trim(address, "[]"), "443"
		}
		ours := addressOf(p.next.PublicURL)
		if ours == "" {
			ours = addressOf(botcontrol.RouterURL("", p.next.ListenAddr))
		}
		ourHost, ourPort, _ := net.SplitHostPort(ours)
		name := normalizeDomain(host)
		here := port == ourPort || port == listenPort(p.next.ListenAddr)
		here = here && (name == normalizeDomain(ourHost) || ownIP(p.next, host))
		byDomain := p.next.Domain != "" && name == p.next.Domain && p.next.Domain == normalizeDomain(p.from.Domain)
		return here && (p.known || byDomain)
	})
}

// addressOf is the host:port that a client of rawURL connects to.
func addressOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func (m *mover) Plan(_ context.Context, file []byte) (string, bool, error) {
	p, err := m.plan(file)
	if err != nil {
		return "", false, err
	}
	of := "копии от " + p.from.Created.Format("02.01.2006 15:04") + " UTC"
	if p.same {
		return fmt.Sprintf("Из %s взять нечего: роутеры из неё (%d) на этом сервере уже есть.", of, len(p.from.Routers)), false, nil
	}
	var s strings.Builder
	if !p.whole {
		fmt.Fprintf(&s, "Добавить роутеры из %s?\n\nНовые: %s.\n\nОстальное на сервере не изменится: к нему уже подключены роутеры, а с адресом и сертификатами из копии они бы его потеряли.",
			of, p.names(p.adopt))
		return s.String(), true, nil
	}
	fmt.Fprintf(&s, "Восстановить настройки из %s?\n\nРоутеры: %s.\n", of, p.names(slices.Collect(maps.Keys(p.from.Routers))))
	if p.next.PublicURL != p.was.PublicURL || p.next.ListenAddr != p.was.ListenAddr {
		fmt.Fprintf(&s, "Адрес, по которому они ищут сервер: %s\n", p.from.PublicURL)
	}
	s.WriteString("Сертификаты сервера станут как в копии: по ним роутеры его узнают.\n")
	if len(p.chats) > 0 {
		fmt.Fprintf(&s, "Доступ к боту получат ещё чаты: %s.\n", strings.Join(p.chats, ", "))
	}
	s.WriteString("\nСервер перезапустится.")
	return s.String(), true, nil
}

func (m *mover) Restore(ctx context.Context, file []byte) (string, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.plan(file)
	if err != nil {
		return "", nil, err
	}
	if _, err := m.store.Adopt(p.from.Routers); err != nil {
		return "", nil, err
	}
	if !p.whole {
		text := fmt.Sprintf("✅ Роутеры добавлены: %s.\n\n", p.names(p.adopt))
		lost := p.lost(p.adopt)
		if len(lost) == 0 {
			return text + "Подключатся сами. Напишу про каждый, который выйдет на связь.", nil, nil
		}
		return text + "Сами сюда не придут: " + p.names(lost) + ". Они ищут сервер по другому адресу или знают его по другому сертификату. " + byHand +
			"\n\nНапишу про каждый роутер, который выйдет на связь.", nil, nil
	}

	if p.next.Domain != "" {
		if err := adoptDomainCert(ctx, autocert.DirCache(p.next.AutocertCacheDir), p.next.Domain, []byte(p.from.DomainCert)); err != nil {
			return "", nil, err
		}
	}
	config, err := p.next.encode()
	if err != nil {
		return "", nil, err
	}
	note := fmt.Sprintf("✅ Настройки восстановлены из копии от %s. Роутеров: %d.\n\n%s Порт %s здесь должен быть открыт снаружи.\n\n"+
		"Про каждый роутер, который подключится, я напишу. Старый сервер, если он ещё работает, выключи:\n%s",
		p.from.Created.Format("02.01.2006"), len(p.from.Routers), p.whatIsLeft(), listenPort(p.next.ListenAddr), botcontrol.StopServer)
	if err := replaceFiles([]newFile{{m.notePath, []byte(note)}, {p.next.KeyPath, []byte(p.from.Key)}, {p.next.CertPath, []byte(p.from.Cert)}, {m.configPath, config}}); err != nil {
		return "", nil, err
	}
	return "♻️ Настройки восстановлены, перезапускаюсь. Через несколько секунд напишу, что осталось сделать.", m.restart, nil
}

const byHand = "На каждом выполни строку, которую даёт бот: 📡 Роутеры → роутер → 📦 Установка агента."

// whatIsLeft is what the operator has to do for the routers to come here.
func (p *move) whatIsLeft() string {
	if name := hostOf(p.from.PublicURL); net.ParseIP(name) != nil && !ownIP(p.next, name) {
		return "Роутеры ищут старый сервер по IP-адресу " + name + ", сами они сюда не придут. " + byHand
	}
	lost := p.lost(slices.Collect(maps.Keys(p.from.Routers)))
	text := "Сами сюда не придут: " + p.names(lost) + ". У них записан другой адрес старого сервера. " + byHand + "\n\n"
	switch len(lost) {
	case 0:
		return p.addressLeft("роутеры подключатся сами")
	case len(p.from.Routers):
		return text + p.addressLeft("эта строка сработает")
	}
	return text + p.addressLeft("остальные роутеры подключатся сами")
}

// addressLeft is what is left to do about the address of the old server for what
// follows to come true.
func (p *move) addressLeft(follows string) string {
	here := net.ParseIP(hostOf(botcontrol.RouterURL("", p.next.ListenAddr)))
	name := hostOf(p.from.PublicURL)
	if net.ParseIP(name) != nil {
		return "Адрес сервера прежний, так что " + follows + "."
	}
	if here == nil || here.IsPrivate() || here.IsLoopback() || here.IsUnspecified() { // behind NAT, for one
		return "Проверь, что A-запись домена " + name + " ведёт на этот сервер, тогда " + follows + "."
	}
	addrs, _ := lookupHost(name)
	if slices.ContainsFunc(addrs, func(a string) bool { return here.Equal(net.ParseIP(a)) }) {
		return "Домен " + name + " уже ведёт сюда, так что " + follows + "."
	}
	text := "Осталось поменять A-запись домена " + name + " на адрес этого сервера: " + here.String() + "."
	if len(addrs) > 0 {
		text += " Сейчас она ведёт на " + strings.Join(addrs, ", ") + "."
	}
	return text + " Когда новая запись разойдётся по DNS, " + follows + "."
}

// names lists routers of the copy as the operator calls them.
func (p *move) names(ids []string) string {
	const most = 30
	slices.Sort(ids)
	var names []string
	for _, id := range ids[:min(most, len(ids))] {
		name := p.from.Routers[id].Name
		if name == "" {
			name = id
		}
		names = append(names, name)
	}
	if more := len(ids) - most; more > 0 {
		names = append(names, fmt.Sprintf("и ещё %d", more))
	}
	if len(names) == 0 {
		return "нет"
	}
	return strings.Join(names, ", ")
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// adoptDomainCert puts the certificate of the domain where autocert looks for one, so
// that the routers can connect at once. It does so only with one that is of use, and
// not in place of a newer one: autocert has another issued then.
func adoptDomainCert(ctx context.Context, cache autocert.Cache, domain string, data []byte) error {
	pair, err := tls.X509KeyPair(data, data)
	if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(domain) != nil || time.Now().After(pair.Leaf.NotAfter) {
		return nil
	}
	if end, err := cachedCertEnd(ctx, cache, domain); err == nil && !end.Before(pair.Leaf.NotAfter) {
		return nil
	}
	return cache.Put(ctx, domain, data)
}

type newFile struct {
	path string
	data []byte
}

// replaceFiles writes all of the files or, if there is one that it cannot write, none:
// the server does not start with a key that is not that of its certificate.
func replaceFiles(files []newFile) error {
	written := map[string]string{}
	defer func() {
		for _, tmp := range written {
			os.Remove(tmp)
		}
	}()
	for _, f := range files {
		tmp, err := os.CreateTemp(filepath.Dir(f.path), "."+filepath.Base(f.path)+".*")
		if err != nil {
			return err
		}
		written[f.path] = tmp.Name()
		_, err = tmp.Write(f.data)
		if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := os.Rename(written[f.path], f.path); err != nil {
			return err
		}
		delete(written, f.path)
	}
	return nil
}

// takeNote returns what a restore has left for the process after it to say, once.
func takeNote(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	_ = os.Remove(path)
	return string(data)
}

// errRestart is how serve ends when the server is to go on with other settings.
var errRestart = errors.New("restarting with the settings from the copy")

// startOver puts a new process of this program into the place of this one, whoever has
// started it. It returns only if that does not work, and then systemd does it.
func startOver() error {
	exe, err := os.Executable()
	if err == nil {
		err = syscall.Exec(exe, os.Args, os.Environ())
	}
	return fmt.Errorf("%w: %w", errRestart, err)
}
