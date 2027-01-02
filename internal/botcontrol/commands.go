package botcontrol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/applog"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/depscan"
	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
	"github.com/kuzzrus/keenetic-xray-go/internal/failover"
	"github.com/kuzzrus/keenetic-xray-go/internal/featuredeps"
	"github.com/kuzzrus/keenetic-xray-go/internal/health"
	"github.com/kuzzrus/keenetic-xray-go/internal/install"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
	"github.com/kuzzrus/keenetic-xray-go/internal/selfupdate"
	"github.com/kuzzrus/keenetic-xray-go/internal/subscription"
	"github.com/kuzzrus/keenetic-xray-go/internal/tungate"
	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
	"github.com/kuzzrus/keenetic-xray-go/internal/xraycore"
	"github.com/kuzzrus/keenetic-xray-go/internal/xrayctl"
)

// RouterHandler implements Handler against a live failover.Daemon (both
// run in the same process -- see the `daemon` subcommand). Mutating
// commands persist to ConfigPath so changes survive a restart; read-only
// commands don't write anything. Every command here is a thin wrapper
// over the same internal/config, internal/subscription, and
// internal/failover calls the CLI itself uses -- this is deliberately not
// a second implementation of any of that logic.
//
// Config is this handler's own independently-loaded *config.Config --
// CFG-01: it used to be the literal same pointer as Daemon's own cfg
// (cmd/keenetic-xray's cmdDaemon loaded config once and handed the one
// pointer to both), which meant every direct field write here (setPorts
// and ~25 others across this file and adaptiveroute.go/dns.go/l7sni.go/
// routes.go/routes_preset.go) raced Daemon.ReloadConfig's *d.cfg = *fresh
// on the daemon's own goroutine -- a real, go-test-race-catchable data
// race, since Handle only ever runs on this handler's own goroutine
// (agent.go's Run loop) while ReloadConfig runs on the daemon's Run
// goroutine. De-aliasing them is race-free for free: nothing in this file
// needs to change, since Config is now private to Handle's one goroutine.
// The one thing that de-aliasing costs is that a CLI-triggered reload
// (SSH + SIGHUP) no longer updates this copy for free -- see
// ConfigReload below for how that gap is closed.
type RouterHandler struct {
	Daemon     *failover.Daemon
	Config     *config.Config
	ConfigPath string

	// AgentToken is what this agent signs in to the control server with. It
	// is here only to be kept out of what Handle returns (scrubSecrets).
	AgentToken string

	// ConfigReload delivers an independently-loaded *config.Config
	// whenever cmd/keenetic-xray's SIGHUP handler applies a config change
	// this handler didn't originate itself (a setup/subscription/proxy0/
	// failover-set CLI command run over SSH while the bot is also live).
	// Handle adopts it (Swap, not Load+Store, to avoid a second SIGHUP
	// landing in the gap between the two) as its very first step, on its
	// own goroutine -- so the next command dispatched after such a
	// reload sees it. Deliberately not the same *config.Config object
	// ReloadConfig itself consumed: ReloadConfig's *d.cfg = *fresh is a
	// shallow copy, so reusing fresh here would leave d.cfg and this
	// handler's adopted copy sharing sub-object memory (the same
	// Profiles backing array, the same *Subscription) -- a narrower
	// version of the exact race de-aliasing Config was meant to remove.
	// Zero value is a no-op: never Store()d -> the bot learns of a change
	// to the file the way it learns of those nobody signals, see
	// adoptReloadedConfig.
	ConfigReload atomic.Pointer[config.Config]

	// XrayBinary and OptPath enrich status/doctor with the xray-core
	// version and free-disk lines. Empty -> that line is skipped. Set by
	// cmdDaemon from the same path helpers the CLI uses.
	XrayBinary string
	OptPath    string

	// TunGate is the daemon's TUN gate (internal/tungate), for the status
	// and doctor lines: whether it is holding the interface closed because
	// the tunnel stopped answering. nil -> those lines are skipped.
	TunGate *tungate.Gate

	// ensureCoreFn is the xray-core installer, injectable so tests don't
	// need a real binary to smoke-test. nil -> xraycore.Ensure.
	ensureCoreFn func(context.Context, xraycore.Options) (string, error)

	// swapCoreFn runs the detached stop/replace/start shell of a tight-flash
	// core swap, injectable so tests don't spawn it. nil -> `sh -c`.
	swapCoreFn func(script string) error

	// scanFn and scanTunnel are routes_scan's two outside dependencies,
	// injectable so tests need neither the network nor a running tunnel.
	// nil -> depscan.Scan and netfetch.TunnelTransport.
	scanFn     func(context.Context, string, depscan.Options) (*depscan.Result, error)
	scanTunnel func() (http.RoundTripper, bool)

	// InitScript is the daemon's init.d script, exec'd by the
	// daemon_restart action. Empty -> that action returns an error.
	InitScript string

	// InstallURL is the install.sh the self_update action re-runs.
	// Empty -> that of the latest release, fetched by its tag (LatestRelease).
	InstallURL string

	// LatestRelease names the release an update installs: its tag, "v0.32.140".
	// The install.sh that runs as root is then the one that release was cut
	// from, and it installs that release -- not whatever `main` holds when the
	// button is pressed, which a commit reaches with no tag, no draft and none
	// of a release's tests. nil with no InstallURL -> self_update returns an
	// error.
	LatestRelease func(ctx context.Context) (string, error)

	// CronFile, WatchdogScript and WatchdogLog back the watchdog_*
	// actions -- same path helpers cmd/keenetic-xray uses
	// (cronFilePath/watchdogScriptPath/watchdogLogPath). WatchdogScript
	// is where install.SetWatchdogCron writes the tiny script the cron
	// entry runs (kept out of the crontab line itself so busybox crond
	// doesn't echo it to syslog every tick). Empty CronFile or
	// WatchdogScript -> the enable/disable actions return an error
	// rather than operating on some surprising default path.
	CronFile       string
	WatchdogScript string
	WatchdogLog    string

	// DaemonLog is the daemon's own rolling log file (applog), tailed by
	// the daemon_log action. Empty -> that action returns an error.
	DaemonLog string

	// Logf writes one line to the daemon's log (main.go's own `logf`
	// closure over applog, shared with watchPostUpdate). nil -> selfUpdate
	// runs the same way but its detached install.sh's outcome leaves no
	// trace anywhere if the daemon never gets far enough to restart.
	Logf func(string, ...any)

	// QualityStatePath is the all-profiles quality-sweep result file
	// (health.State). Empty or absent -> status just omits that block.
	QualityStatePath string

	// SubRefreshStatePath is the daemon's periodic subscription refresh
	// bookkeeping (subscription.RefreshState). Empty or absent -> status says
	// the refresh has not happened yet.
	SubRefreshStatePath string

	// SelfUpdateMarker is where selfUpdate drops its rollback marker
	// (selfupdate.Marker) before re-running install.sh. Empty -> no
	// rollback point is recorded (the update still runs).
	SelfUpdateMarker string

	// SelfUpdateLog is where the detached install.sh run's stdout/stderr
	// go -- a real file, unlike this project's own daemon log, so the
	// detached process's writes never depend on this Go process staying
	// alive to service a pipe. Empty -> the run's own output is
	// discarded (still safe: /dev/null, not a pipe).
	SelfUpdateLog string

	// SelfUpdateLock's mtime marks a self-update run in progress, so a
	// second click while one is already running gets turned away instead
	// of racing it. Empty -> no lock is taken (a double-click can still
	// race, same as before this existed).
	SelfUpdateLock string

	// AdaptiveRouteStatePath is where adaptiveRouteClassifyLoop persists
	// its classifier state (cmd/keenetic-xray's adaptiveRouteStatePath) --
	// adaptiveRouteFlush deletes it as part of clearing adaptive
	// routing's learned state. Empty -> flush skips that step (nothing
	// to delete, or the path genuinely isn't configured).
	AdaptiveRouteStatePath string

	// ReconcileL7SNI places or removes the NFLOG rules of the L7 capture so
	// they match the saved config (cmd/keenetic-xray's reconcileL7SNI, which
	// does nothing off a router or with l7sni off). nil -> the QUIC mode
	// actions only save, and say the daemon's own reconcile will follow.
	ReconcileL7SNI func(ctx context.Context) error

	// ReconcileAdaptive is the daemon's own repair of the adaptive redirect
	// (cmd/keenetic-xray's reconcileAdaptiveRoute). It leaves the rule out while
	// the tunnel is dead, which nothing in this package knows. nil -> the
	// periodic repair gets to it.
	ReconcileAdaptive func(ctx context.Context)

	// EnsureDeps provides what a feature needs before it is switched on
	// (featuredeps.Ensure). nil -> the real one; a test sets it so the
	// enabling actions can run without opkg or a router.
	EnsureDeps func(ctx context.Context, f featuredeps.Feature) featuredeps.Result

	// L7SNIStatsText renders what the L7 capture has counted, from the file
	// the daemon publishes (cmd/keenetic-xray's printL7SNIStats). nil -> the
	// l7sni_stats action returns an error.
	L7SNIStatsText func() (string, error)

	// L7SNINames is the sentence about what the L7 capture matches the names it
	// reads against -- the config's lists, the router's own -- and whether that is
	// nothing (cmd/keenetic-xray's l7sniNamesLine). nil -> the L7 screen does not
	// say.
	L7SNINames func(ctx context.Context) (line string, none bool)

	// Explain answers the explain action: why a name or an address goes through
	// the tunnel or does not (cmd/keenetic-xray's explainNow, the same text as
	// `keenetic-xray explain`). nil -> the action says this agent cannot.
	Explain func(ctx context.Context, query string) (string, error)

	// SelfUpdateEvents, if set, receives one Event when the detached
	// install.sh run started by selfUpdate fails outright (before ever
	// reaching a daemon restart). Logf already records the same failure
	// to the daemon log either way -- this exists because a log line the
	// operator has to remember to go check isn't the same as reaching
	// the chat the way every other self-update outcome already does (see
	// watchPostUpdate's own use of an Events channel for the
	// post-restart confirmation/rollback case). nil -> the failure is
	// still logged via Logf, just not pushed to chat.
	SelfUpdateEvents chan<- Event
}

// installURL is the install.sh of one release.
func installURL(tag string) string {
	return "https://raw.githubusercontent.com/" + selfupdate.Repo + "/" + tag + "/install.sh"
}

// Handle implements Handler. It scrubs known secrets out of both the
// output and any error before they leave the router for the control
// server (and from there, the chat).
func (h *RouterHandler) Handle(ctx context.Context, cmd Command) (string, error) {
	h.adoptReloadedConfig()
	out, err := h.handle(ctx, cmd)
	// A source that comes with this very command is in no config yet -- not
	// when the command fails, which is when the answer quotes it: a fetch that
	// was refused names the URL it asked, token and all. Only of the commands
	// that take a source: a DoH server's URL, say, is what its command is to
	// show.
	//
	// And what these commands fetch may answer with an address that is nowhere
	// at all: the one a provider redirects to, or the source in a spelling
	// nobody thought of. So their answers go the way the automatic refresh's
	// do before a chat sees them (subscription.RedactURLs): no address keeps
	// its path.
	scrub := func(s string) string {
		var given []string
		switch cmd.Action {
		case ActionSubSetURL, ActionSetPrimarySource, ActionSetBackupSource:
			given = cmd.Args
		}
		s = h.scrubSecrets(s, given...)
		switch cmd.Action {
		case ActionSubSetURL, ActionSubRefresh, ActionSubSetPrimary, ActionSubSetBackup, ActionSetPrimarySource, ActionSetBackupSource:
			s = subscription.RedactURLs(s)
		}
		return s
	}
	out = scrub(out)
	if err != nil {
		err = errors.New(scrub(err.Error()))
	}
	return out, err
}

// selfUpdateChain is the shell command that downloads install.sh into dir with
// fetch and runs it with run; after goes last, whatever became of the rest.
//
// dir is made for root alone, and mkdir fails on a name that is taken. Then
// nothing is run and nothing is removed: what is there is not this run's. It
// used to be removed first, by a name anybody could have worked out, and once
// more at the end.
func selfUpdateChain(dir, fetch, run, after string) string {
	return "if (umask 077; mkdir " + dir + "); then " + fetch + " && " + run +
		"; rc=$?; rm -rf " + dir + "; else rc=1; fi" + after + "; exit $rc"
}

// selfUpdateChangedNothing reports whether an update chain that has failed
// left the program as it was, so that the marker written for it says nothing
// true: it is not "an update that did not come up" then, and a restart of the
// daemon for any other reason must not report a reinstall. before and now are
// the program's stamps (selfupdate.ProgramStamp).
//
// cut is the error of the chain's context. Cut short by
// selfUpdateOverallTimeout, the shell is gone and what it had started is not:
// an installer that is still at it may replace the program yet, and the daemon
// after that has to find the marker. One that got as far as replacing it
// leaves the marker to that daemon as well, which watches what it became.
func selfUpdateChangedNothing(cut error, before, now string) bool {
	return cut == nil && before != "" && before == now
}

// sourceLabel stands in what a chat is sent where a source was.
const sourceLabel = "<источник-URL>"

// span is a stretch of a text that is to go, and what is to stand there.
type span struct {
	from, to int
	label    string
}

// cutSpans puts its label where each span was. Spans that overlap are one,
// under the label of the one that begins first.
func cutSpans(s string, spans []span) string {
	if len(spans) == 0 {
		return s
	}
	slices.SortStableFunc(spans, func(a, b span) int { return a.from - b.from })
	var b strings.Builder
	at := 0
	for i := 0; i < len(spans); {
		cut := spans[i]
		for i++; i < len(spans) && spans[i].from < cut.to; i++ {
			cut.to = max(cut.to, spans[i].to)
		}
		b.WriteString(s[at:cut.from])
		b.WriteString(cut.label)
		at = cut.to
	}
	b.WriteString(s[at:])
	return b.String()
}

// urlForms is the link u as it was given; as net/url writes it out again, which
// is how a failed request names it, with whatever it escapes differently; and
// with the password hidden, both ways there are: URL.Redacted's `user:xxxxx@`
// and net/http's `user:***@`, which is the one in the error of a request that
// failed. No forms for what is not a link.
func urlForms(u string) []string {
	if !strings.Contains(u, "://") {
		return nil
	}
	forms := []string{u}
	p, err := url.Parse(u)
	if err != nil {
		return forms
	}
	forms = append(forms, p.String(), p.Redacted())
	if _, has := p.User.Password(); has {
		forms = append(forms, strings.Replace(p.String(), p.User.String()+"@", p.User.Username()+":***@", 1))
	}
	return forms
}

// addressEnd is where the address ends that s[:end] is the beginning of: at a
// blank, a quote or an angle bracket, less what a sentence puts after it.
func addressEnd(s string, end int) int {
	stop := end
	for stop < len(s) && !strings.ContainsRune(" \t\r\n\"'`<>", rune(s[stop])) {
		stop++
	}
	for stop > end && strings.ContainsRune(":;,.)", rune(s[stop-1])) {
		stop--
	}
	return stop
}

// adoptReloadedConfig picks up a config change from the CLI/SIGHUP path
// (see ConfigReload's own doc comment), if one arrived since the last
// command. A no-op the overwhelming majority of the time (SIGHUP-triggered
// reloads are rare -- an operator running a CLI command over SSH while
// the bot is also live), so an unconditional Swap on every Handle call is
// cheap enough not to need a fast-path check first.
//
// And one from anybody who has written config.json since Config last agreed
// with it, SIGHUP or none: the file is read again before the command gets to
// change and save what would otherwise be an old copy. Not every change to the
// file comes with a SIGHUP -- `profile add`, `profile remove` and the `agent`
// commands save it and tell nobody, and so do the daemon's own background
// refreshes -- and Config was then saved over it whole by the next button
// pressed in the bot: the profile just added over SSH was gone.
//
// Whether they agree is asked of the config itself (config.IsFile), which
// knows the file it was read from or last saved to. The bot used to keep a
// note of its own, taken by looking at the file after each save -- and a save
// by somebody else that fell between the two was noted as the bot's. Every
// command after that found the file "as we left it", did not read it, and had
// its save refused (config.ErrChangedMeanwhile) until the daemon was restarted.
func (h *RouterHandler) adoptReloadedConfig() {
	if fresh := h.ConfigReload.Swap(nil); fresh != nil {
		// The copy was read when the signal came, and a command of ours may
		// have saved since. Then it is not what the file holds any more, and
		// the file gets read below; the copy is for when there is none to read.
		h.Config = fresh
	}
	if h.ConfigPath == "" {
		return
	}
	if _, err := os.Stat(h.ConfigPath); err != nil || (h.Config != nil && h.Config.IsFile(h.ConfigPath)) {
		return // not there yet (a fresh install), or as we left it
	}
	fresh, err := config.Load(h.ConfigPath)
	if err != nil {
		return // what is in memory is the better copy then, and the next save puts it back
	}
	h.Config = fresh
}

// saveConfig writes Config to config.json.
func (h *RouterHandler) saveConfig() error {
	if err := h.Config.Save(h.ConfigPath); err != nil {
		if errors.Is(err, config.ErrChangedMeanwhile) {
			// Somebody saved between the start of this command and now. The
			// next command reads the file again (adoptReloadedConfig), and
			// what this one changed in memory goes with the old copy.
			return fmt.Errorf("настройки только что изменила другая команда (по SSH или сам демон) — эта ничего не записала, повторите её: %w", err)
		}
		return err
	}
	return nil
}

// scrubSecrets removes values that must never reach the chat. A
// subscription URL, since many providers carry an access token in its path
// or query and a failed refresh surfaces the URL verbatim in a *url.Error;
// and every secret the config and the agent hold -- a profile's UUID or
// password, a WireGuard key, the RCI token, the agent's own token -- since a
// command that fails tends to echo what it was run with: an xray that
// rejects its config, an ndmc line, a request that was refused. The router
// is the only place the raw values are known, so this happens here at the
// boundary, not in the bot.
//
// given are the sources a command came with, which are in no config yet.
//
// A source is a link or a URL in every spelling it is quoted in (urlForms),
// and it goes to the end of the address it stands in (addressEnd): what
// follows a source in the same address is as much a secret as the source is.
// With `https://h/sub` in the config, `https://h/sub/TOKEN` would keep its
// token otherwise.
//
// Everything is looked for in the text as it came, and only then is anything
// taken out (cutSpans). Taken out one after another, the cut of one took the
// beginning of the next with it -- a source run on to the end of its address
// in `https://a/s?next=https://b/o'neil/TOKEN`, or over a password in
// `https://a/s?key=abc'SECRET` -- and what was left of that one was no secret
// anybody knew; which it was went by the order they were cut in.
func (h *RouterHandler) scrubSecrets(s string, given ...string) string {
	if s == "" {
		return s
	}
	var spans []span
	mark := func(form, label string, toAddressEnd bool) {
		for at := 0; form != ""; {
			i := strings.Index(s[at:], form)
			if i < 0 {
				return
			}
			from := at + i
			to := from + len(form)
			if toAddressEnd {
				to = addressEnd(s, to)
			}
			spans = append(spans, span{from, to, label})
			at = from + 1
		}
	}
	// secret is a secret as it is and as a URL carries it (secretForms).
	secret := func(v, label string) {
		for _, form := range secretForms(v) {
			mark(form, label, false)
		}
	}

	var kept []string
	if c := h.Config; c != nil {
		if c.Subscription != nil {
			kept = append(kept, c.Subscription.URL)
		}
		if c.PrimarySource != nil {
			kept = append(kept, c.PrimarySource.URL)
		}
		if c.BackupSource != nil {
			kept = append(kept, c.BackupSource.URL)
		}
	}
	for _, u := range append(slices.Clone(given), kept...) {
		for _, form := range urlForms(strings.TrimSpace(u)) {
			mark(form, sourceLabel, true)
		}
	}
	for _, u := range kept {
		// As it is written there, too, where it is no link. Not what came
		// with a command: its other arguments are words.
		mark(u, sourceLabel, false)
	}
	// The token this agent signs in to the control server with: whoever has it
	// is this router, as far as the server can tell.
	secret(h.AgentToken, "<токен-агента>")
	if c := h.Config; c != nil {
		// The WG-transport pre-shared / secret keys can land in a failed
		// ndmc command echoed back in an error.
		for _, k := range []string{c.WGTransport.PSK, c.WGTransport.XraySecretKey} {
			secret(k, "<wg-ключ>")
		}
		// The RCI token carries administrator rights on the router.
		secret(c.RCI.Token, "<rci-токен>")
		// What is left of config.Secrets after the two above, which have
		// names of their own: what a profile connects with.
		for _, v := range c.Secrets() {
			secret(v, "<секрет-профиля>")
		}
	}
	return cutSpans(s, spans)
}

// secretForms is a secret as it is, and as it stands in a URL: what fails is
// often a request, and the error then has the address it was made to -- a
// naive proxy's `https://user:p%40ss@host`, a key in a query. A password with
// an @ or a slash in it, or a base64 key with its + and =, went to the chat
// in that spelling, which the plain one does not match. The longer forms come
// first, so that nothing of one is left by the cut of a shorter.
func secretForms(secret string) []string {
	if secret == "" {
		return nil
	}
	userinfo := strings.TrimPrefix(url.UserPassword("", secret).String(), ":")
	forms := []string{secret}
	for _, form := range []string{url.QueryEscape(secret), url.PathEscape(secret), userinfo} {
		if !slices.Contains(forms, form) {
			forms = append(forms, form)
		}
	}
	slices.SortStableFunc(forms, func(a, b string) int { return len(b) - len(a) })
	return forms
}

func (h *RouterHandler) handle(ctx context.Context, cmd Command) (string, error) {
	switch cmd.Action {
	case ActionMCP:
		return mcpstate.For(h.ConfigPath).Control(ctx, cmd.Args)
	case ActionStatus:
		return h.status(ctx), nil
	case ActionDoctor:
		return h.doctor(ctx), nil
	case ActionSwitchPrimary:
		return h.switchTo(ctx, failover.RolePrimary)
	case ActionSwitchBackup:
		return h.switchTo(ctx, failover.RoleBackup)
	case ActionProfileList, ActionSubList:
		return h.profileList(), nil
	case ActionSubSetURL:
		return h.subSetURL(cmd.Args)
	case ActionSubRefresh:
		return h.subRefresh(ctx)
	case ActionSubSetPrimary:
		return h.subSetRole(ctx, cmd.Args, true)
	case ActionSubSetBackup:
		return h.subSetRole(ctx, cmd.Args, false)
	case ActionSubAuto:
		return h.subAuto(cmd.Args)
	case ActionSetPrimarySource:
		return h.setSlotSource(ctx, true, cmd.Args)
	case ActionSetBackupSource:
		return h.setSlotSource(ctx, false, cmd.Args)
	case ActionProxy0Show:
		return h.proxy0Show(ctx), nil
	case ActionProxy0On:
		return h.proxy0Set(ctx)
	case ActionProxy0Off, "proxy0_off":
		return h.proxy0Off(ctx)
	case ActionProxy0Config, ActionProxy0Move:
		return h.proxy0Config(ctx, cmd.Args)
	case ActionSetMSS:
		return h.setMSS(ctx, cmd.Args)
	case ActionWGTransportShow:
		return h.wgTransportShow(ctx)
	case ActionWGTransportOn:
		return h.wgTransportOn(ctx)
	case ActionWGTransportOff, "wg_off": // an older server also gets the guard
		return h.wgTransportOff(ctx)
	case ActionTunTransportShow:
		return h.tunTransportShow(ctx)
	case ActionTunTransportOn:
		return h.tunTransportOn(ctx)
	case ActionTunTransportOff, "tun_off":
		return h.tunTransportOff(ctx)
	case ActionAdaptiveRouteShow:
		return h.adaptiveRouteShow(ctx)
	case ActionAdaptiveRouteOn:
		return h.adaptiveRouteOn(ctx)
	case ActionAdaptiveRouteOff:
		return h.adaptiveRouteOff(ctx)
	case ActionAdaptiveRouteFlush:
		return h.adaptiveRouteFlush(ctx)
	case ActionAdaptiveRouteSetTTL:
		return h.adaptiveRouteSetTTL(cmd.Args)
	case ActionAdaptiveRouteSetBlockThreshold:
		return h.adaptiveRouteSetBlockThreshold(cmd.Args)
	case ActionAdaptiveRouteSetKnownRangeWidth:
		return h.adaptiveRouteSetKnownRangeWidth(cmd.Args)
	case ActionAdaptiveRouteSetCheck:
		return h.adaptiveRouteSetCheck(cmd.Args)
	case ActionAdaptiveRouteNames:
		return h.adaptiveRouteNames(cmd.Args)
	case ActionAdaptiveRouteList:
		return h.adaptiveRouteList(ctx)
	case ActionAdaptiveRouteExclude:
		return h.adaptiveRouteExclude(ctx, cmd.Args)
	case ActionAdaptiveRouteInclude:
		return h.adaptiveRouteInclude(cmd.Args)
	case ActionAdaptiveRouteExcluded:
		return h.adaptiveRouteExcluded()
	case ActionL7SNIOn:
		return h.l7sniOn(ctx)
	case ActionL7SNIOff:
		return h.l7sniOff(ctx)
	case ActionL7SNIQUICOff:
		return h.l7sniQUIC(ctx, config.L7SNIQUICOff)
	case ActionL7SNIQUICObserve:
		return h.l7sniQUIC(ctx, config.L7SNIQUICObserve)
	case ActionL7SNIQUICAct:
		return h.l7sniQUIC(ctx, config.L7SNIQUICAct)
	case ActionL7SNIStats:
		return h.l7sniStats()
	case ActionL7SNIShow:
		return h.l7sniShow(ctx), nil
	case ActionExplain:
		return h.explain(ctx, cmd.Args)
	case ActionRCIShow:
		return h.rciShow(ctx), nil
	case ActionRCIOn:
		return h.rciOn(ctx)
	case ActionRCIOff:
		return h.rciOff()
	case ActionRCIToken:
		return h.rciToken(ctx, cmd.Args)
	case ActionDaemonRestart:
		return h.daemonRestart()
	case ActionEnsureCore:
		return h.ensureCore(ctx)
	case ActionUpdateCore:
		return h.updateCore(ctx, cmd.Args)
	case ActionSelfUpdate:
		return h.selfUpdate(ctx)
	case ActionFailoverShow:
		return h.Config.Failover.TunablesText(), nil
	case ActionFailoverSet:
		return h.setFailoverTunable(ctx, cmd.Args)
	case ActionWatchdogShow:
		return h.watchdogShow()
	case ActionWatchdogEnable:
		return h.watchdogEnable()
	case ActionWatchdogDisable:
		return h.watchdogDisable()
	case ActionWatchdogLog:
		return h.watchdogLog()
	case ActionDaemonLog:
		return h.daemonLog(cmd.Args)
	case ActionSetPorts:
		return h.setPorts(ctx, cmd.Args)
	case ActionSetInbound:
		return h.setInbound(ctx, cmd.Args)
	case ActionRoutesList:
		return h.routesListText(), nil
	case ActionRoutesShow:
		return h.routesShow(ctx, cmd.Args)
	case ActionRoutesManual:
		return h.routesManual(ctx)
	case ActionRoutesAddIP:
		return h.routesAddIP(ctx, cmd.Args)
	case ActionRoutesScan:
		return h.routesScan(ctx, cmd.Args)
	case ActionRoutesAdd:
		return h.routesAdd(ctx, cmd.Args)
	case ActionRoutesDel:
		return h.routesDel(ctx, cmd.Args)
	case ActionRoutesRemoveList:
		return h.routesRemoveList(ctx, cmd.Args)
	case ActionRoutesToggle:
		return h.routesToggle(ctx, cmd.Args)
	case ActionRoutesSetIface:
		return h.routesSetIface(ctx, cmd.Args)
	case ActionRoutesNames:
		return h.routesNames(), nil
	case ActionRoutesPresetList:
		return h.routesPresetList(), nil
	case ActionRoutesPresetAdd:
		return h.routesPresetAdd(ctx, cmd.Args)
	case ActionRoutesPresetSync:
		return h.routesPresetSync(ctx, cmd.Args)
	case ActionRoutesPresetUpdate:
		return h.routesPresetUpdate(ctx)
	case ActionDNSShow:
		return h.dnsShow(ctx)
	case ActionDNSTest:
		return h.dnsTest(ctx, cmd.Args)
	case ActionDNSTestTop:
		return h.dnsTestTop(ctx)
	case ActionDNSPreset:
		return h.dnsPreset(ctx, cmd.Args)
	case ActionDNSPresetMulti:
		return h.dnsPresetMulti(ctx, cmd.Args)
	case ActionDNSSet:
		return h.dnsSet(ctx, cmd.Args)
	case ActionDNSOff:
		return h.dnsOff(ctx)
	case ActionAddonList:
		return h.addonList(ctx)
	case ActionAddonShow:
		return h.addonShow(ctx, cmd.Args)
	case ActionAddonStatus:
		return h.addonStatus(ctx, cmd.Args)
	case ActionAddonInstall:
		return h.addonInstall(ctx, cmd.Args)
	case ActionAddonRemove:
		return h.addonRemove(ctx, cmd.Args)
	case ActionAddonConfigure:
		return h.addonConfigure(ctx, cmd.Args)
	case ActionDiag:
		return h.diag(ctx)
	default:
		return "", fmt.Errorf("unknown action %q", cmd.Action)
	}
}

func (h *RouterHandler) status(ctx context.Context) string {
	var b strings.Builder
	fmt.Fprintf(&b, "agent: %s\n", version.String())
	fmt.Fprintf(&b, "variant: %s\n", h.Config.Variant)
	if h.XrayBinary != "" {
		if v, err := xraycore.CachedVersion(h.XrayBinary); err == nil {
			fmt.Fprintf(&b, "xray-core: %s\n", CoreVersionLabel(v))
		}
	}

	if snap, ran := h.Daemon.Snapshot(ctx); !ran {
		b.WriteString("failover: демон не отвечает\n")
	} else {
		fmt.Fprintf(&b, "failover: %s (в эфире: %s)\n", snap.State, h.roleRemark(snap.LiveRole))
		if up := time.Since(snap.StartedAt); up > 0 {
			fmt.Fprintf(&b, "uptime: %s\n", shortDur(up))
		}
		if n := len(snap.Transitions); n > 0 {
			last := snap.Transitions[n-1]
			fmt.Fprintf(&b, "последнее переключение: %s назад — %s\n",
				shortDur(time.Since(last.At)), describeTransition(last))
		}
		if snap.Wait > 0 {
			b.WriteString(waitLine(snap.Wait, snap.Relapses))
			b.WriteByte('\n')
		}
		if drops := countPrimaryDrops(snap.Transitions, time.Now().Add(-time.Hour)); drops >= 2 {
			fmt.Fprintf(&b, "⚠️ primary нестабилен: %d переключений за час\n", drops)
		}
	}

	if p := h.Config.Primary(); p != nil {
		fmt.Fprintf(&b, "primary: %s (%s:%d)\n", p.Remark, p.Address, p.Port)
	}
	if bk := h.Config.Backup(); bk != nil {
		fmt.Fprintf(&b, "backup: %s (%s:%d)\n", bk.Remark, bk.Address, bk.Port)
	}
	if len(h.Config.Profiles) > 1 && h.Config.PrimaryIndex == h.Config.BackupIndex {
		b.WriteString("⚠️ primary и backup — один профиль, failover не сработает\n")
	}
	if warning := InactiveProfileWarning(h.Config); warning != "" {
		fmt.Fprintln(&b, warning)
	}

	fmt.Fprintf(&b, "xray: %s, %s\n", portState(h.Config.Failover.SOCKSInbound(), "socks5"),
		portState(h.Config.Failover.HTTPInbound(), "http"))

	// Router -> xray transports. Proxy0 and the WG transport can both be
	// on at once, so render whichever are configured.
	if h.Config.Proxy0.Enabled {
		fmt.Fprintf(&b, "proxy0: вкл → %s/%s", h.Config.Proxy0.IfaceName(), h.Config.Proxy0.ProtoName())
		if keenetic.Available() {
			if host, port, ok, err := keenetic.Proxy0Upstream(ctx, h.Config.Proxy0.Interface); err == nil && ok {
				fmt.Fprintf(&b, " → %s:%d", host, port)
			}
		}
		b.WriteByte('\n')
	} else {
		b.WriteString("proxy0: выкл\n")
	}
	if w := h.Config.WGTransport; w.Enabled {
		fmt.Fprintf(&b, "wg-транспорт: вкл → %s :%d", w.Iface, w.WGPort())
		if keenetic.Available() && w.Iface != "" {
			if keenetic.WGInterfaceUp(ctx, w.Iface) {
				b.WriteString(" (поднят)")
			} else {
				b.WriteString(" (не поднят ⚠️)")
			}
		}
		b.WriteByte('\n')
	}
	if h.Config.TunTransport.Enabled {
		b.WriteString(h.tunStatus(ctx))
		b.WriteByte('\n')
	}

	if s := h.Config.Subscription; s != nil && s.URL != "" {
		// A refresh by the daemon with nothing to change leaves this handler's
		// copy of the config alone, so "when" also comes from its own state file.
		st := subscription.LoadRefreshState(h.SubRefreshStatePath)
		if last := subscription.LastRefresh(h.Config, st); last.IsZero() {
			fmt.Fprintf(&b, "подписка: %d профилей, ещё не обновлялась\n", len(h.Config.Profiles))
		} else {
			fmt.Fprintf(&b, "подписка: %d профилей, обновлена %s назад\n",
				len(h.Config.Profiles), shortDur(time.Since(last)))
		}
		b.WriteString(subscription.AutoStatus(h.Config, st, time.Now(), false))
		b.WriteByte('\n')
	}

	if h.QualityStatePath != "" {
		if block := health.StatusLines(health.Load(h.QualityStatePath), time.Now()); block != "" {
			b.WriteString(block)
			b.WriteByte('\n')
		}
	}

	return b.String()
}

// tunStatus is the TUN transport's card for `status`: the interface,
// whether xray holds its device (the carrier -- what the router's `auto`
// routes follow, so "no carrier" means listed traffic is going straight to
// the ISP right now), whether the live xray carries the inbound, and the
// device's own packet counters -- the only ground truth of traffic through
// it, since the exit IP is the same for every transport.
func (h *RouterHandler) tunStatus(ctx context.Context) string {
	t := h.Config.TunTransport
	if t.Iface == "" {
		return "tun-транспорт: вкл, интерфейс ещё не создан ⚠️"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "tun-транспорт: вкл → %s", t.Iface)
	if keenetic.Available() {
		switch l, err := keenetic.TunLinkState(ctx, t.Iface); {
		case err != nil:
			b.WriteString(" (не прочитан ⚠️)")
		case l.CarrierUp():
			b.WriteString(" (xray держит устройство)")
		default:
			b.WriteString(" (несущей нет ⚠️ — трафик по спискам идёт напрямую)")
		}
	}
	if h.Daemon != nil {
		if h.Daemon.TunInboundLive() {
			b.WriteString(" · tun-inbound в xray: есть")
		} else {
			b.WriteString(" · tun-inbound в xray: нет ⚠️")
		}
	}
	if line := h.tunGateLine(); line != "" {
		b.WriteString("\n  " + line)
	}
	if c, ok := keenetic.ReadTunCounts(t.DeviceName()); ok {
		b.WriteString("\n  трафик устройства: " + c.Summary())
	}
	return b.String()
}

// tunGateLine says whether the TUN gate is holding the interface closed.
// "" when there is no gate, or it is open and has nothing to report.
func (h *RouterHandler) tunGateLine() string {
	if h.TunGate == nil {
		return ""
	}
	closed, since, why := h.TunGate.State()
	if !closed {
		return "ворота: открыты (туннель отвечает)"
	}
	line := fmt.Sprintf("ворота: ЗАКРЫТЫ %s назад ⚠️ — туннель не отвечает, трафик по спискам идёт напрямую", shortDur(time.Since(since)))
	if why != "" {
		line += " (" + why + ")"
	}
	return line
}

// doctorTun is doctor's block for the TUN transport.
func (h *RouterHandler) doctorTun(ctx context.Context, check func(bool, string)) {
	t := h.Config.TunTransport
	if t.Iface == "" {
		check(false, "TUN-транспорт включён, но интерфейс не создан — transport tun on")
		return
	}
	// While the gate holds the interface down on purpose, being down is not
	// a fault; everything else still is.
	intact := keenetic.TunTransportIntact
	if h.TunGate != nil && h.TunGate.Closed() {
		intact = keenetic.TunTransportPresent
	}
	ok, why, err := intact(ctx, t.Iface, t.TunMTU())
	switch {
	case err != nil:
		check(false, "TUN-транспорт "+t.Iface+": не прочитан: "+err.Error())
		return
	case !ok:
		check(false, "TUN-транспорт "+t.Iface+": "+why+" — демон пересоберёт интерфейс в течение 2 минут")
		return
	}
	check(true, "TUN-транспорт "+t.Iface+" на месте")
	if h.TunGate != nil {
		if closed, _, why := h.TunGate.State(); closed {
			check(false, "ворота TUN закрыты: "+why+" — трафик по спискам идёт напрямую, пока туннель не ответит")
		} else {
			check(true, "ворота TUN открыты (туннель отвечает на проверки)")
		}
	}
	if l, err := keenetic.TunLinkState(ctx, t.Iface); err == nil {
		check(l.CarrierUp(), "xray держит устройство "+t.DeviceName()+" (иначе трафик по спискам идёт напрямую)")
	}
	if h.Daemon != nil {
		check(h.Daemon.TunInboundLive(), "tun-inbound в живом xray (если нет: ждёт устройство, либо демон снял его после падений xray)")
	}
}

// doctor mirrors `keenetic-xray doctor` as chat text: pass/fail lines
// plus an info line, and a trailing count instead of a process exit code.
func (h *RouterHandler) doctor(ctx context.Context) string {
	var b strings.Builder
	fail := 0
	check := func(ok bool, msg string) {
		if ok {
			fmt.Fprintf(&b, "✅ %s\n", msg)
		} else {
			fmt.Fprintf(&b, "❌ %s\n", msg)
			fail++
		}
	}

	check(len(h.Config.Profiles) > 0, "есть хотя бы один профиль")
	check(h.Config.Primary() != nil, "выбран primary")
	check(h.Config.Backup() != nil, "выбран backup")
	if err := h.Config.Validate(); err != nil {
		check(false, "конфиг валиден: "+err.Error())
	} else {
		check(true, "конфиг валиден")
	}

	if h.XrayBinary != "" {
		if v, err := xraycore.Version(h.XrayBinary); err != nil {
			check(false, "xray-core запускается: "+err.Error())
		} else {
			check(true, v)
		}
		if why := SuperliteTrouble(h.Config, h.XrayBinary); why != "" {
			check(false, why)
		}
	}

	for _, port := range []int{h.Config.Failover.SOCKSInbound(), h.Config.Failover.HTTPInbound()} {
		if port > 0 {
			check(portListening(port), fmt.Sprintf("xray слушает :%d", port))
		}
	}

	if h.Config.Proxy0.Enabled && keenetic.Available() {
		host, port, ok, err := keenetic.Proxy0Upstream(ctx, h.Config.Proxy0.Interface)
		switch {
		case err != nil:
			check(false, "proxy0 upstream: "+err.Error())
		case !ok:
			check(false, "proxy0 включён, но upstream не задан")
		default:
			check(port == h.Config.Proxy0Port(),
				fmt.Sprintf("proxy0 upstream %s:%d совпадает с портом %d", host, port, h.Config.Proxy0Port()))
		}
	}

	if mss := h.Config.Proxy0.MSSClampValue(); h.Config.Proxy0.Enabled && mss > 0 && keenetic.Available() && keenetic.IptablesPresent() {
		check(keenetic.MSSClampInPlace(ctx, mss), fmt.Sprintf("MSS-клампинг %d на месте", mss))
	}

	if w := h.Config.WGTransport; w.Enabled && w.Iface != "" && keenetic.Available() {
		check(keenetic.WGInterfaceUp(ctx, w.Iface), "WG-транспорт "+w.Iface+" поднят")
	}
	if h.Config.TunTransport.Enabled && keenetic.Available() {
		h.doctorTun(ctx, check)
	}

	if h.OptPath != "" {
		if free, err := diskspace.FreeBytes(h.OptPath); err == nil {
			fmt.Fprintf(&b, "ℹ️ свободно на %s: %d МБ\n", h.OptPath, free/1024/1024)
		}
	}

	if h.Daemon != nil {
		if snap, ok := h.Daemon.Snapshot(ctx); ok {
			if s := probeSummary(snap.Probes, time.Now()); s != "" {
				fmt.Fprintf(&b, "ℹ️ %s\n", s)
			}
		}
	}

	if fail == 0 {
		b.WriteString("\nвсе проверки пройдены")
	} else {
		fmt.Fprintf(&b, "\nпроблем: %d", fail)
	}
	return b.String()
}

// roleRemark is the Remark of the profile in the given failover role, or
// a placeholder when it isn't configured.
func (h *RouterHandler) roleRemark(role failover.Role) string {
	p := h.Config.Primary()
	if role == failover.RoleBackup {
		p = h.Config.Backup()
	}
	if p == nil {
		return "?"
	}
	return p.Remark
}

// portState renders "слушает :PORT (label)" or "НЕ слушает :PORT (label) ⚠️"
// for one of xray's local inbounds.
func portState(port int, label string) string {
	if port == 0 {
		return label + " выкл"
	}
	if portListening(port) {
		return fmt.Sprintf("слушает :%d (%s)", port, label)
	}
	return fmt.Sprintf("НЕ слушает :%d (%s) ⚠️", port, label)
}

// portListening reports whether something accepts TCP on 127.0.0.1:port.
// When Proxy0 is on, xray binds 0.0.0.0, which loopback still reaches.
func portListening(port int) bool {
	if port <= 0 {
		return false
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 400*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// shortDur renders a duration compactly: "45s", "12m", "3h12m", "6d4h".
func shortDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d.Seconds())) + "s"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + "m"
	case d < 24*time.Hour:
		h := int(d.Hours())
		if m := int(d.Minutes()) % 60; m != 0 {
			return fmt.Sprintf("%dh%dm", h, m)
		}
		return strconv.Itoa(h) + "h"
	default:
		days := int(d.Hours()) / 24
		if h := int(d.Hours()) % 24; h != 0 {
			return fmt.Sprintf("%dd%dh", days, h)
		}
		return strconv.Itoa(days) + "d"
	}
}

// probeSummary condenses the recent health-check history into a few
// lines for `doctor`: the ok/fail split, failures grouped by class with
// how long ago the last of each was, and the latency of successful
// checks. Empty string when there's no history yet.
func probeSummary(probes []failover.ProbeResult, now time.Time) string {
	if len(probes) == 0 {
		return ""
	}
	ok := 0
	var reasons []string           // insertion order
	cnt := map[string]int{}        // reason -> count
	last := map[string]time.Time{} // reason -> most recent At
	var latSum time.Duration
	var latMax time.Duration
	latN := 0
	for _, p := range probes {
		if p.OK {
			ok++
			latSum += p.Latency
			latN++
			if p.Latency > latMax {
				latMax = p.Latency
			}
			continue
		}
		r := p.Reason
		if r == "" {
			r = "ошибка"
		}
		if _, seen := cnt[r]; !seen {
			reasons = append(reasons, r)
		}
		cnt[r]++
		if p.At.After(last[r]) {
			last[r] = p.At
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "health-check (%d посл.): %d ✅ / %d ❌", len(probes), ok, len(probes)-ok)
	if len(reasons) > 0 {
		parts := make([]string, 0, len(reasons))
		for _, r := range reasons {
			parts = append(parts, fmt.Sprintf("%s ×%d (посл. %s назад)", r, cnt[r], shortDur(now.Sub(last[r]))))
		}
		fmt.Fprintf(&b, "\n  ❌ %s", strings.Join(parts, ", "))
	}
	if latN > 0 {
		fmt.Fprintf(&b, "\n  ⏱ %dмс средн / %dмс макс", latSum.Milliseconds()/int64(latN), latMax.Milliseconds())
	}
	return b.String()
}

// countPrimaryDrops counts how many times the daemon left primary
// (ActivePrimary -> Cooldown) within the given window -- the "how often
// is it flapping" number for `status`.
func countPrimaryDrops(transitions []failover.Transition, since time.Time) int {
	n := 0
	for _, t := range transitions {
		if t.At.After(since) && t.From == failover.StateActivePrimary && t.To == failover.StateCooldown {
			n++
		}
	}
	return n
}

// waitLine says why production is still on backup and until when.
func waitLine(wait time.Duration, relapses int) string {
	if relapses > 0 {
		return fmt.Sprintf("⏳ primary падает раз за разом: на backup ещё %s, потом проверю его снова", waitText(wait))
	}
	return fmt.Sprintf("⏳ на backup ещё %s, потом проверю primary", waitText(wait))
}

// waitText is subscription.HumanDuration that also works for less than a
// minute: rollback_backoff_seconds can be set to anything.
func waitText(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d с", int(d.Round(time.Second).Seconds()))
	}
	return subscription.HumanDuration(d)
}

// describeTransition glosses a state change in one Russian phrase.
func describeTransition(t failover.Transition) string {
	stay := "" // on backup
	if t.Wait > 0 {
		stay = " на " + waitText(t.Wait)
	}
	switch {
	case t.To == failover.StateActiveBackup && t.From == failover.StateConfirmingRecovery:
		return "откат на backup" + stay + " — primary не удержался"
	case t.To == failover.StateActiveBackup && t.From == failover.StateTestingRecovery:
		// Backup answers again before the wait is over, or the operator
		// switched to it: the transition doesn't tell which.
		if t.Wait > 0 {
			return "остаюсь на backup ещё " + waitText(t.Wait)
		}
		return "остаюсь на backup"
	case t.To == failover.StateActiveBackup && t.From == failover.StateCooldown:
		return "работаю через backup, primary пока не трогаю"
	case t.To == failover.StateActiveBackup:
		return "переключение на backup"
	case t.To == failover.StateConfirmingRecovery:
		return "переключился на primary, проверяю"
	case t.To == failover.StateActivePrimary:
		return "возврат на primary"
	case t.To == failover.StateTestingRecovery:
		return "проверка восстановления primary"
	case t.To == failover.StateCooldown && t.From == failover.StateActivePrimary && t.Wait > 0:
		return "primary снова недоступен — уход на backup" + stay
	case t.To == failover.StateCooldown && t.From == failover.StateActivePrimary:
		return "primary недоступен — уход на backup"
	case t.To == failover.StateCooldown && t.From == failover.StateConfirmingRecovery:
		return "primary восстановился"
	case t.To == failover.StateCooldown:
		return "пауза после переключения"
	default:
		return t.From.String() + " → " + t.To.String()
	}
}

func (h *RouterHandler) switchTo(ctx context.Context, role failover.Role) (string, error) {
	err := h.Daemon.ForceSwitch(ctx, role)
	if errors.Is(err, failover.ErrPending) {
		// Not a failure, and saying so had people send the command again: the
		// daemon was busy with a probe, took the switch after it, and is at it.
		return fmt.Sprintf("switching to %s: the daemon has taken the command and is still at it", role), nil
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("switched to %s", role), nil
}

// rebindXray makes a config change take effect, and reports whether it
// actually managed to: true if either path below fired, false if
// neither could (the caller should tell the user a manual restart is
// needed -- silently claiming success here is exactly what made a real
// bug hard to spot live: a bot-triggered adaptiveRouteOn racing the
// daemon's own first-ever Run() startup hit Snapshot's ok=false window,
// fell through to the old Primary()&&Backup() guard below (which this
// single-profile router could never satisfy), did nothing at all, and
// still told the user "адаптивная маршрутизация включена" -- looked
// broken until an unrelated manual restart happened to apply it).
//
// If the daemon is in its Run loop, re-applies the current live role
// (xray regenerates its production config and restarts -- no full
// daemon restart, Proxy0 left alone). If the daemon isn't answering
// right now -- Run hasn't reached its command-serving loop yet (a
// narrow window right at daemon startup: Run's own first SwitchLiveTo,
// spawning xray-core, is still in flight) or hasn't been started at
// all -- and there's at least a primary profile configured, kicks a
// detached init.d restart so the daemon actually comes up serving.
// Primary alone is the right bar here, not Primary&&Backup: Run()
// itself only truly idles (serves nothing) with no primary at all --
// see Run's own "no backup -- supervising primary, no automatic
// switching" branch -- a single-profile router is fully able to run,
// same lesson as #167's ReloadConfig fix.
func (h *RouterHandler) rebindXray(ctx context.Context) bool {
	if h.Daemon == nil {
		return false
	}
	// h.Config is this handler's own independently-loaded copy (CFG-01 --
	// see its own doc comment), so this is a real field-by-field copy
	// into the daemon's separate object, refreshing the two fields only
	// computed at startup (realActions.proxy, Machine's tunable counts)
	// in addition to re-applying the current live role, unlike a bare
	// ForceSwitch. Matters here specifically because a bot action can
	// change the SOCKS/HTTP port (setPorts) or a failover tunable
	// (setFailoverTunable used to skip this and restart the whole
	// daemon instead) -- either would otherwise leave realActions.proxy
	// stale, so future health-check probes would dial the *old* port.
	//
	// Asked once. A Snapshot used to go first, to see that the daemon is
	// there, and one that the daemon took and had not answered in time sent
	// a daemon that was only busy into a restart.
	if h.Daemon.ReloadConfig(ctx, h.Config) {
		return true
	}
	if h.Config.Primary() != nil {
		return h.restartDaemonDetached() == nil
	}
	return false
}

// restartDaemonDetached spawns a detached "sleep 2; <InitScript> restart"
// so the caller's own command result can be posted to the control server
// before the init script SIGTERMs this process. Best-effort beyond that:
// the restart itself is fire-and-forget once spawned.
func (h *RouterHandler) restartDaemonDetached() error {
	if h.InitScript == "" {
		return fmt.Errorf("init-скрипт не задан")
	}
	c := exec.Command("sh", "-c", "sleep 2; "+h.InitScript+" restart")
	detach(c)
	if err := c.Start(); err != nil {
		return fmt.Errorf("запуск перезапуска: %w", err)
	}
	go func() { _ = c.Wait() }() // reap the shell if we outlive the sleep
	return nil
}

func (h *RouterHandler) proxy0Show(ctx context.Context) string {
	on := "выкл"
	if h.Config.Proxy0.Enabled {
		on = "вкл"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "proxy0: %s (%s, %s)\n%s\n", on, h.Config.Proxy0.IfaceName(), h.Config.Proxy0.ProtoName(), inboundSummary(h.Config.Failover))
	if w := h.Config.WGTransport; w.Enabled {
		fmt.Fprintf(&b, "WG вкл (%s, :%d)\n", w.Iface, w.WGPort())
	} else {
		b.WriteString("WG выкл\n")
	}
	if !keenetic.Available() {
		b.WriteString("ndmc недоступен (не роутер Keenetic?)")
		return b.String()
	}
	if ip, err := keenetic.LANIP(ctx, h.Config.Proxy0.LANIP); err == nil {
		fmt.Fprintf(&b, "LAN IP роутера: %s\n", ip)
	}
	host, port, ok, err := keenetic.Proxy0Upstream(ctx, h.Config.Proxy0.Interface)
	switch {
	case err != nil:
		fmt.Fprintf(&b, "upstream: ошибка чтения (%v)\n", err)
	case ok:
		fmt.Fprintf(&b, "upstream: %s:%d\n", host, port)
	default:
		b.WriteString("upstream: не задан\n")
	}
	fmt.Fprintf(&b, "MSS-клампинг: %s", h.Config.Proxy0.MSSClampText())
	return b.String()
}

func (h *RouterHandler) proxy0Set(ctx context.Context) (string, error) {
	if h.Config.Proxy0Port() == 0 {
		return "", fmt.Errorf("сначала включите вход %s", strings.ToUpper(h.Config.Proxy0.ProtoName()))
	}
	if !keenetic.Available() {
		return "", fmt.Errorf("ndmc не найден -- работает только на роутере Keenetic")
	}
	ip, err := keenetic.LANIP(ctx, h.Config.Proxy0.LANIP)
	if err != nil {
		return "", fmt.Errorf("определение LAN IP роутера: %w", err)
	}
	port := h.Config.Proxy0Port()
	if port <= 0 {
		return "", fmt.Errorf("не настроен порт для proxy0.protocol %q", h.Config.Proxy0.Protocol)
	}
	if err := keenetic.ConfigureProxy0(ctx, keenetic.Proxy0Options{
		Interface:    h.Config.Proxy0.Interface,
		UpstreamHost: ip,
		UpstreamPort: port,
		Protocol:     h.Config.Proxy0.Protocol,
	}); err != nil {
		return "", err
	}
	h.Config.Proxy0.Enabled = true
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	h.rebindXray(ctx)
	return fmt.Sprintf("proxy0 включён → %s:%d. Назначьте устройства/политики на Proxy0 в UI Keenetic.", ip, port), nil
}

func (h *RouterHandler) proxy0Off(ctx context.Context) (string, error) {
	if err := keenetic.CheckInterfaceUnused(ctx, h.Config.Proxy0.IfaceName(), botDesiredRoutes(h.Config.Routing)); err != nil {
		return "", err
	}
	if err := keenetic.DisableProxy0(ctx, h.Config.Proxy0.Interface); err != nil {
		return "", err
	}
	prev := h.Config.Proxy0.Enabled
	h.Config.Proxy0.Enabled = false
	if err := h.saveConfig(); err != nil {
		h.Config.Proxy0.Enabled = prev
		return "", err
	}
	h.rebindXray(ctx)
	return "proxy0 выключен (xray снова слушает loopback после rebind)", nil
}

// proxy0Config changes which local protocol (socks5/http) and which
// Keenetic Proxy interface (Proxy0, Proxy1, ...) the daemon points at
// the local inbound. args[0]=protocol, args[1]=interface;
// an empty string in either position keeps the current value. When
// Proxy0 is already on the change is applied immediately (the previous
// interface is brought down first if it changed); otherwise it's just
// saved for the next enable.
func (h *RouterHandler) proxy0Config(ctx context.Context, args []string) (string, error) {
	if len(args) != 2 {
		return "", fmt.Errorf("usage: proxy0_config <protocol|\"\"> <interface|\"\">")
	}
	proto, iface := args[0], args[1]
	if proto == "" && iface == "" {
		return "", fmt.Errorf("нечего менять: укажи протокол и/или интерфейс")
	}
	switch proto {
	case "", "socks5", "http":
	default:
		return "", fmt.Errorf("протокол %q: нужно socks5 или http", proto)
	}
	if !config.ValidProxyIface(iface) {
		return "", fmt.Errorf("интерфейс %q: нужно имя вида Proxy0 или Proxy1", iface)
	}

	old := h.Config.Proxy0
	next := old
	if proto != "" {
		next.Protocol = proto
	}
	if iface != "" {
		next.Interface = iface
	}
	moving := old.Enabled && old.IfaceName() != next.IfaceName()
	if moving {
		if err := keenetic.CheckInterfaceUnused(ctx, old.IfaceName(), botDesiredRoutes(h.Config.Routing)); err != nil {
			return "", err
		}
	}
	h.Config.Proxy0 = next
	if h.Config.Proxy0Port() == 0 {
		name := h.Config.Proxy0.ProtoName()
		h.Config.Proxy0 = old
		return "", fmt.Errorf("сначала включите вход %s", strings.ToUpper(name))
	}
	if err := h.saveConfig(); err != nil {
		h.Config.Proxy0 = old
		return "", err
	}

	summary := fmt.Sprintf("proxy0: %s через %s (порт %d)",
		h.Config.Proxy0.ProtoName(), h.Config.Proxy0.IfaceName(), h.Config.Proxy0Port())
	if !h.Config.Proxy0.Enabled {
		return summary + "\nсохранено — применится при включении proxy0", nil
	}

	if moving && keenetic.Available() {
		if err := keenetic.DisableProxy0(ctx, old.Interface); err != nil {
			summary += fmt.Sprintf("\n⚠️ прежний интерфейс %s не опущен: %v", old.IfaceName(), err)
		}
	}
	out, err := h.proxy0Set(ctx)
	if err != nil {
		return "", err
	}
	return summary + "\n" + out, nil
}

// setMSS sets Proxy0.MSSClamp and, while Proxy0 is on, (re)installs the
// forwarded-TCP MSS-clamp rule -- the PMTU black-hole fix. args[0] is
// "auto" | "off" | a 1200..1452 decimal. Pulls in iptables via opkg if
// the router doesn't have it.
func (h *RouterHandler) setMSS(ctx context.Context, args []string) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("usage: set_mss <auto|off|1200..1452>")
	}
	v, err := config.ParseMSSClampArg(args[0])
	if err != nil {
		return "", err
	}
	h.Config.Proxy0.MSSClamp = v
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	summary := "MSS-клампинг (Proxy0): " + h.Config.Proxy0.MSSClampText()

	if !h.Config.Proxy0.Enabled {
		return summary + "\nсохранено — применится при включении proxy0", nil
	}
	mss := h.Config.Proxy0.MSSClampValue()
	if mss <= 0 {
		if err := keenetic.ClearMSSClamp(ctx); err != nil {
			return "", fmt.Errorf("снятие правила: %w", err)
		}
		return summary + "\nправило снято", nil
	}
	var note string
	if !keenetic.IptablesPresent() {
		if err := keenetic.EnsureIptables(ctx); err != nil {
			return "", fmt.Errorf("iptables недоступен: %w", err)
		}
		note = "\niptables установлен через opkg"
	}
	if err := keenetic.SetMSSClamp(ctx, mss); err != nil {
		return "", err
	}
	return summary + note + fmt.Sprintf("\nправило установлено: forwarded TCP MSS → %d", mss), nil
}

// wgTransportShow reports the in-router WireGuard transport state (config
// + live interface).
func (h *RouterHandler) wgTransportShow(ctx context.Context) (string, error) {
	w := h.Config.WGTransport
	var b strings.Builder
	switch {
	case !w.Enabled:
		b.WriteString("WG-транспорт: выкл")
	case !w.Ready():
		iface := w.Iface
		if iface == "" {
			iface = "интерфейс не выбран"
		}
		fmt.Fprintf(&b, "WG-транспорт: вкл (%s) — ключи ещё не согласованы", iface)
	default:
		fmt.Fprintf(&b, "WG-транспорт: вкл — %s, xray :%d, MTU %d", w.Iface, w.WGPort(), w.WGMTU())
	}
	if keenetic.Available() && w.Iface != "" {
		if live, err := keenetic.ShowWGTransport(ctx, w.Iface); err == nil && live != "" {
			b.WriteString("\n" + live)
		}
	}
	return b.String(), nil
}

// wgTransportOn creates/reconciles the Keenetic WireGuard interface,
// generating the xray-side keypair + PSK on first run, and rebinds xray
// so the `wireguard` inbound comes up.
func (h *RouterHandler) wgTransportOn(ctx context.Context) (string, error) {
	if !keenetic.Available() {
		return "", fmt.Errorf("ndmc не найден — работает только на роутере Keenetic")
	}
	if err := SuperliteRefuses(h.XrayBinary, config.SuperliteNoWG); err != nil {
		return "", err
	}
	if _, err := h.Config.WGTransport.EnsureKeys(); err != nil {
		return "", err
	}
	ip, err := keenetic.LANIP(ctx, h.Config.Proxy0.LANIP)
	if err != nil {
		return "", fmt.Errorf("определение LAN IP роутера: %w", err)
	}
	if h.Config.WGTransport.Iface == "" {
		iface, err := keenetic.FreeWireguardIface(ctx)
		if err != nil {
			return "", err
		}
		h.Config.WGTransport.Iface = iface
	}
	w := h.Config.WGTransport
	spec := keenetic.WGTransportSpec{
		Iface:      w.Iface,
		Address:    w.WGAddr(),
		MTU:        w.WGMTU(),
		PeerPubKey: w.XrayPublicKey,
		PeerPSK:    w.PSK,
		Endpoint:   net.JoinHostPort(ip, strconv.Itoa(w.WGPort())),
		Keepalive:  25,
	}
	kpub, err := keenetic.ApplyWGTransport(ctx, spec)
	if err != nil {
		return "", err
	}
	h.Config.WGTransport.Enabled = true
	h.Config.WGTransport.KeeneticPublicKey = kpub
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	h.rebindXray(ctx)
	return fmt.Sprintf("WG-транспорт включён: %s (MTU %d), xray :%d.\n"+
		"Заворачивай трафик: 📍 Маршруты → список с интерфейсом %s (или политикой Keenetic).",
		spec.Iface, spec.MTU, w.WGPort(), spec.Iface), nil
}

// wgTransportOff removes the Keenetic WireGuard interface and rebinds
// xray without the inbound. Keys stay in config for a fast re-enable.
func (h *RouterHandler) wgTransportOff(ctx context.Context) (string, error) {
	w := &h.Config.WGTransport
	configured := ""
	if w.Enabled {
		configured = w.Iface
	}
	removed, err := keenetic.ClearUnusedWGTransport(ctx, configured, botDesiredRoutes(h.Config.Routing))
	if err != nil {
		return "", err
	}
	if !w.Enabled {
		if removed != "" {
			return "WG-транспорт выключен. Удалён оставшийся интерфейс " + removed, nil
		}
		return "WG-транспорт уже выключен", nil
	}
	w.Enabled = false
	if err := h.saveConfig(); err != nil {
		w.Enabled = true
		return "", err
	}
	if !h.rebindXray(ctx) {
		return "WG-транспорт выключен. Для применения настроек Xray запустите или перезапустите демон.", nil
	}
	return "WG-транспорт выключен", nil
}

// tunTransportShow reports the OpkgTun transport: config + the live
// interface and its device counters.
func (h *RouterHandler) tunTransportShow(ctx context.Context) (string, error) {
	t := h.Config.TunTransport
	var b strings.Builder
	if !t.Enabled {
		b.WriteString("TUN-транспорт: выкл")
	} else {
		iface := t.Iface
		if iface == "" {
			iface = "интерфейс не выбран"
		}
		fmt.Fprintf(&b, "TUN-транспорт: вкл — %s, MTU %d", iface, t.TunMTU())
	}
	if keenetic.Available() {
		if live, err := keenetic.ShowTunTransport(ctx, t.Iface); err == nil && live != "" {
			b.WriteString("\n" + live)
		}
	}
	if t.Enabled && h.Daemon != nil {
		if h.Daemon.TunInboundLive() {
			b.WriteString("\ntun-inbound в живом xray: есть")
		} else {
			b.WriteString("\ntun-inbound в живом xray: нет ⚠️ (ждёт устройство, либо демон снял его после падений xray)")
		}
	}
	return b.String(), nil
}

// tunTransportOn stands up the OpkgTun interface and rebinds xray so the
// `tun` inbound attaches to its device. The installed core is asked first
// whether it knows the inbound at all -- before the router is touched.
func (h *RouterHandler) tunTransportOn(ctx context.Context) (string, error) {
	if !keenetic.Available() {
		return "", fmt.Errorf("ndmc не найден — работает только на роутере Keenetic")
	}
	if h.XrayBinary != "" {
		if err := SuperliteRefuses(h.XrayBinary, config.SuperliteNoTun); err != nil {
			return "", err
		}
		if err := xrayctl.CheckTunSupport(ctx, h.XrayBinary, h.Config.TunTransport.TunMTU()); err != nil {
			return "", fmt.Errorf("установленный xray-core не принимает tun-inbound (нужна свежая сборка, v26.x): %w", err)
		}
	}
	if h.Config.TunTransport.Iface == "" {
		iface, err := keenetic.FreeOpkgTunIface(ctx)
		if err != nil {
			return "", err
		}
		h.Config.TunTransport.Iface = iface
	}
	t := h.Config.TunTransport
	spec := keenetic.TunTransportSpec{Iface: t.Iface, Address: t.TunAddr(), MTU: t.TunMTU()}
	if err := keenetic.ApplyTunTransport(ctx, spec); err != nil {
		return "", err
	}
	h.Config.TunTransport.Enabled = true
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	h.rebindXray(ctx)
	return fmt.Sprintf("TUN-транспорт включён: %s (MTU %d).\n"+
		"Заворачивай трафик: 📍 Маршруты → список с интерфейсом %s (или политикой Keenetic).\n"+
		"Пока xray не работает, маршруты в этот интерфейс сами снимаются и трафик идёт напрямую.",
		spec.Iface, spec.MTU, spec.Iface), nil
}

// tunTransportOff takes the inbound out of xray first, waits for xray to
// let go of the device, and only then removes the interface -- never the
// device out from under a process that holds it. The pinned interface name
// is released so the next `on` picks the lowest free one again.
func (h *RouterHandler) tunTransportOff(ctx context.Context) (string, error) {
	prev := h.Config.TunTransport
	lists := botDesiredRoutes(h.Config.Routing)
	if !prev.Enabled {
		removed, err := keenetic.ClearUnusedTunTransport(ctx, "", lists)
		if err != nil {
			return "", err
		}
		if removed != "" {
			return "TUN-транспорт выключен. Удалён оставшийся интерфейс " + removed, nil
		}
		return "TUN-транспорт уже выключен", nil
	}
	iface := prev.Iface
	if err := keenetic.CheckInterfaceUnused(ctx, iface, lists); err != nil {
		return "", err
	}
	h.Config.TunTransport.Enabled = false
	h.Config.TunTransport.Iface = ""
	if err := h.saveConfig(); err != nil {
		h.Config.TunTransport = prev
		return "", err
	}
	h.rebindXray(ctx)
	keenetic.WaitTunCarrierGone(ctx, iface, 20*time.Second)
	if _, err := keenetic.ClearUnusedTunTransport(ctx, iface, lists); err != nil {
		return "", fmt.Errorf("TUN выключен, но интерфейс не снят. %w", err)
	}
	return "TUN-транспорт выключен", nil
}

// daemonRestart spawns a detached "restart after a short delay" so this
// process can post the command result before the init script SIGTERMs
// it. The replacement daemon reconnects on its own and emits daemon_start.
func (h *RouterHandler) daemonRestart() (string, error) {
	if err := h.restartDaemonDetached(); err != nil {
		return "", err
	}
	return "перезапуск демона через 2с…", nil
}

// setFailoverTunable adjusts one health-check/failover knob and applies
// it live via rebindXray (Daemon.ReloadConfig refreshes Machine's own
// copy of these counts -- they used to be fixed at construction, which
// is why this needed a full daemon restart before).
func (h *RouterHandler) setFailoverTunable(ctx context.Context, args []string) (string, error) {
	if len(args) != 2 {
		return "", fmt.Errorf("usage: set <key> <value>")
	}
	if err := h.Config.Failover.SetTunable(args[0], args[1]); err != nil {
		return "", err
	}
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	h.rebindXray(ctx)
	out := fmt.Sprintf("%s = %s.", args[0], args[1])
	if config.TunableNeedsRestart(args[0]) {
		out += "\n⚠️ сохранено, но применится после перезапуска демона: ♻️ Рестарт демона"
	}
	return out, nil
}

// watchdogShow reports both halves of "is this actually working": the
// cron entry (WatchdogEnabled) and a cron daemon actually being there to
// run it (CronRunning) -- an enabled entry with no cron daemon behind it
// is silently inert, which is exactly the gap this closes.
func (h *RouterHandler) watchdogShow() (string, error) {
	if h.CronFile == "" {
		return "", fmt.Errorf("вотчдог не настроен для этого агента")
	}
	enabled, err := install.WatchdogEnabled(h.CronFile)
	if err != nil {
		return "", err
	}
	cron := "работает"
	if !install.CronRunning() {
		cron = "НЕ запущен — запись ниже не сработает, пока его нет"
	}
	return fmt.Sprintf("вотчдог: %v (проверка каждые %s через %s)\ncron: %s",
		enabled, install.WatchdogSchedule, h.InitScript, cron), nil
}

// watchdogEnable makes sure a cron daemon exists first (installing the
// Entware `cron` package via opkg if needed), then writes the entry --
// "enable" is a single button-press action rather than requiring cron
// to already be present, same sequence `keenetic-xray watchdog enable`
// runs over SSH.
func (h *RouterHandler) watchdogEnable() (string, error) {
	if h.CronFile == "" || h.WatchdogScript == "" || h.InitScript == "" {
		return "", fmt.Errorf("вотчдог не настроен для этого агента")
	}
	if err := install.EnsureCron(); err != nil {
		return "", fmt.Errorf("cron недоступен и не установился: %w", err)
	}
	if err := install.SetWatchdogCron(h.CronFile, h.WatchdogScript, h.InitScript, h.WatchdogLog, true); err != nil {
		return "", err
	}
	return "вотчдог включён (cron подтверждён работающим)", nil
}

func (h *RouterHandler) watchdogDisable() (string, error) {
	if h.CronFile == "" || h.WatchdogScript == "" {
		return "", fmt.Errorf("вотчдог не настроен для этого агента")
	}
	if err := install.SetWatchdogCron(h.CronFile, h.WatchdogScript, h.InitScript, h.WatchdogLog, false); err != nil {
		return "", err
	}
	return "вотчдог выключен", nil
}

// watchdogLog returns the tail of WatchdogLog -- restart events only,
// not routine ticks (see install.SetWatchdogCron), so an empty result
// means the watchdog has never had to intervene.
func (h *RouterHandler) watchdogLog() (string, error) {
	const maxLines = 40
	if h.WatchdogLog == "" {
		return "", fmt.Errorf("вотчдог не настроен для этого агента")
	}
	data, err := os.ReadFile(h.WatchdogLog)
	if err != nil {
		if os.IsNotExist(err) {
			return "перезапусков не зафиксировано", nil
		}
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 0 || (len(lines) == 1 && lines[0] == "") {
		return "перезапусков не зафиксировано", nil
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n"), nil
}

// daemonLog tails the daemon's own rolling log (applog). args[0], if
// given, is the line count; default 200, capped at 500 -- a line-count
// cap alone doesn't bound the actual text length (BOT-05: 500 lines can
// easily run well past Telegram's per-message limit), so the reply
// fitting a chat message is TelegramBot.send/editMessageText's own job
// (truncateForTelegram), not this cap's.
func (h *RouterHandler) daemonLog(args []string) (string, error) {
	if h.DaemonLog == "" {
		return "", fmt.Errorf("лог демона не настроен для этого агента")
	}
	n := 200
	if len(args) > 0 {
		if v, err := strconv.Atoi(strings.TrimSpace(args[0])); err == nil && v > 0 {
			n = v
		}
	}
	if n > 500 {
		n = 500
	}
	out, err := applog.Tail(h.DaemonLog, n)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(out) == "" {
		return "лог пуст", nil
	}
	return out, nil
}

func inboundSummary(f config.FailoverConfig) string {
	state := func(disabled bool) string {
		if disabled {
			return "выкл"
		}
		return "вкл"
	}
	return fmt.Sprintf("SOCKS5 %s (:%d) · HTTP %s (:%d)", state(f.SOCKSDisabled), f.SOCKSPort, state(f.HTTPDisabled), f.HTTPPort)
}

// setInbound uses explicit states so that a repeated Telegram callback is safe.
func (h *RouterHandler) setInbound(ctx context.Context, args []string) (string, error) {
	if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
		return "", fmt.Errorf("usage: set_inbound <socks5|http> <on|off>")
	}
	f, p := &h.Config.Failover, h.Config.Proxy0
	disabled, port, other := &f.SOCKSDisabled, f.SOCKSPort, "HTTP"
	switch args[0] {
	case "http":
		disabled, port, other = &f.HTTPDisabled, f.HTTPPort, "SOCKS5"
	case "socks5":
	default:
		return "", fmt.Errorf("укажите socks5 или http")
	}
	off := args[1] == "off"
	if *disabled == off {
		return inboundSummary(*f), nil
	}
	if off {
		if f.SOCKSDisabled || f.HTTPDisabled {
			return "", fmt.Errorf("для проверок связи нужен хотя бы один вход. Сначала включите %s", other)
		}
		if p.Enabled && p.ProtoName() == args[0] {
			return "", fmt.Errorf("%s использует этот вход. Сначала выберите «Proxy → %s»", p.IfaceName(), other)
		}
		// The router may be wired by hand, or the last change of
		// protocol may have been saved without reaching Keenetic.
		if err := keenetic.CheckProxyPortUnused(ctx, port, p.LANIP, botDesiredRoutes(h.Config.Routing)); err != nil {
			return "", err
		}
	}
	*disabled = off
	if err := h.saveConfig(); err != nil {
		*disabled = !off
		return "", err
	}
	msg := inboundSummary(*f)
	if !h.rebindXray(ctx) {
		msg += "\nНастройки сохранены. Для применения запустите или перезапустите демон."
	}
	return msg, nil
}

// setPorts changes the saved numbers without enabling a disabled inbound.
// ReloadConfig also refreshes the endpoint used for live probes.
//
// If Proxy0 is already enabled, also re-points its Keenetic-side
// upstream binding (proxy0Set, which recomputes Config.Proxy0Port --
// now reflecting the port just saved) -- otherwise LAN traffic routed
// through Proxy0 would keep hitting the port it was last pointed at.
// That step is best-effort: its failure is reported alongside the
// success of the port change itself, not as an overall failure, since
// the port change already took effect regardless.
func (h *RouterHandler) setPorts(ctx context.Context, args []string) (string, error) {
	if len(args) != 2 {
		return "", fmt.Errorf("usage: set_ports <socks-port> <http-port>")
	}
	socksPort, err := strconv.Atoi(args[0])
	if err != nil || socksPort < 1 || socksPort > 65535 {
		return "", fmt.Errorf("некорректный SOCKS-порт %q (1-65535)", args[0])
	}
	httpPort, err := strconv.Atoi(args[1])
	if err != nil || httpPort < 1 || httpPort > 65535 {
		return "", fmt.Errorf("некорректный HTTP-порт %q (1-65535)", args[1])
	}
	if socksPort == httpPort {
		return "", fmt.Errorf("SOCKS и HTTP порты должны различаться")
	}

	prevSOCKS, prevHTTP := h.Config.Failover.SOCKSPort, h.Config.Failover.HTTPPort
	h.Config.Failover.SOCKSPort = socksPort
	h.Config.Failover.HTTPPort = httpPort
	// Roll back on a Save failure -- most commonly now Config.Validate's
	// own port-conflict check (CFG-02: e.g. HTTP landing on the naive
	// sidecar's port), not just a disk error. Leaving the rejected values
	// in memory here, even though they were never written to disk, would
	// leave this handler's own subsequent reads (e.g. a later status
	// command) showing ports that were never actually accepted.
	if err := h.saveConfig(); err != nil {
		h.Config.Failover.SOCKSPort, h.Config.Failover.HTTPPort = prevSOCKS, prevHTTP
		return "", err
	}
	h.rebindXray(ctx)

	msg := fmt.Sprintf("SOCKS: %d, HTTP: %d", socksPort, httpPort)
	if h.Config.Failover.SOCKSDisabled || h.Config.Failover.HTTPDisabled {
		msg = inboundSummary(h.Config.Failover)
	}
	if h.Config.Proxy0.Enabled {
		if _, err := h.proxy0Set(ctx); err != nil {
			return msg + fmt.Sprintf(" (⚠️ proxy0 не перенастроен: %v — выполните proxy0 on ещё раз)", err), nil
		}
		msg += " (proxy0 перенаправлен на новый порт)"
	}
	return msg, nil
}

// selfUpdate re-runs install.sh (whole keenetic-xray package: new .ipk,
// opkg install, postinst, daemon restart). Detached with a short delay
// so this process can post the result before opkg replaces the binary
// under it.
//
// First it drops a rollback marker (where to go back to: the last version
// seen working here, and the exact .ipk of it) so the restarted daemon can
// watch itself come up and, if it doesn't, hand the operator a one-line
// `keenetic-xray internal self-rollback`.
// selfUpdateOverallTimeout bounds the detached self-update chain as a
// WHOLE (curl, install.sh's own fetches, opkg install, postinst --
// ensure-xray-core, postinst-setup's cron check, S99 start) -- found
// live (2026-09-16): every individual step already had its own timeout
// (including this project's own curl calls, #159) except postinst-
// setup's conditional cronOpkgInstall (bounded separately, see
// internal/install/watchdog.go), but nothing bounded the child AS A
// WHOLE. A future unbounded step anywhere in that chain, or several
// slow-but-individually-bounded steps compounding (a stalled TCP
// connection an embedded router's busybox curl doesn't always time out
// as cleanly as a desktop build, a genuine xray-core reinstall, opkg's
// own dependency resolution), could still hang logSelfUpdateOutcome's
// c.Wait() forever with nothing ever logged or reported -- exactly the
// "запущено, then silence" symptom that kept recurring even after
// #159/#193/#196/#197 each closed one specific cause of it. 15 minutes
// comfortably covers the slowest legitimate path (roughly 8 minutes of
// this project's own curl timeouts plus up to 6 more for a genuine
// xray-core reinstall) with margin, while guaranteeing this eventually
// gets logged instead of hanging indefinitely.
const selfUpdateOverallTimeout = 15 * time.Minute

func (h *RouterHandler) selfUpdate(ctx context.Context) (string, error) {
	// A second click while one run is already in flight used to just
	// race it -- two overlapping opkg installs, two prerm/postinst
	// cycles. Lock freshness (not mere existence) so a run that crashed
	// hard enough to never reach its own cleanup doesn't wedge every
	// future attempt -- see selfUpdateLockPath's own doc comment.
	if h.SelfUpdateLock != "" {
		if fi, err := os.Stat(h.SelfUpdateLock); err == nil && time.Since(fi.ModTime()) < selfUpdateOverallTimeout {
			return "", fmt.Errorf("обновление уже выполняется (начато %s назад) — дождитесь завершения", shortDur(time.Since(fi.ModTime())))
		}
		_ = os.WriteFile(h.SelfUpdateLock, nil, 0o644) // best-effort -- a write failure just means no lock, not a blocked update
	}

	unlock := func() {
		if h.SelfUpdateLock != "" {
			_ = os.Remove(h.SelfUpdateLock)
		}
	}

	url, tag := h.InstallURL, ""
	if url == "" {
		var err error
		if tag, err = h.latestRelease(ctx); err != nil {
			unlock()
			return "", fmt.Errorf("не узнал, какой релиз последний (%w) — обновление не начато, попробуйте позже", err)
		}
		url = installURL(tag)
	}

	// The marker is one attempt; the way back it names is not this version
	// unless this version has been seen working (selfupdate.WayBack). Pressed
	// a second time after an update that did not come up, "update" used to
	// write the version that did not come up over the one that had worked.
	rollbackNote := ""
	var marker selfupdate.Marker
	wroteMarker := false
	before, hadMarker := selfupdate.Marker{}, false
	if h.SelfUpdateMarker != "" {
		before, hadMarker = selfupdate.ReadMarker(h.SelfUpdateMarker)
		program, _ := selfExe()
		m, err := selfupdate.NewMarker(version.Version, program, selfupdate.WayBack(h.SelfUpdateMarker, version.Version), nil)
		if err != nil {
			rollbackNote = " (без точки отката: " + err.Error() + ")"
		} else {
			rollbackNote = shellRollbackNote(selfupdate.PrepareRollback(ctx, h.SelfUpdateMarker, &m), exec.LookPath)
			if err := selfupdate.WriteMarker(h.SelfUpdateMarker, m); err != nil {
				rollbackNote = " (маркер отката не записан: " + err.Error() + ")"
			} else {
				marker, wroteMarker = m, true
			}
		}
	}
	// unmark takes this attempt's marker back, when the attempt installed
	// nothing: what was there before it is the operator's rollback point.
	// Unless it is somebody else's by now (ReplaceMarkerOf).
	unmark := func() {
		switch {
		case !wroteMarker:
		case hadMarker:
			_ = selfupdate.ReplaceMarkerOf(h.SelfUpdateMarker, marker, &before)
		default:
			_ = selfupdate.ClearMarkerOf(h.SelfUpdateMarker, marker)
		}
	}

	// Download-then-run, not `curl ... | sh`: a shell pipeline's exit
	// status (what c.Wait() below observes) is the *last* command's --
	// with no pipefail (not portable to busybox ash anyway), a curl
	// failure that produces no output would leave `sh` running on an
	// empty script and exiting 0, masking the real failure just as badly
	// as the discarded output/error this whole function exists to fix.
	// $$ (the shell's own pid) keeps this unique -- a fixed path would let
	// two overlapping runs (a double tap, or a retry before the first
	// finishes: this whole command already sleeps 2s before it does
	// anything) race on the same file, one's `rm -f` deleting it out from
	// under the other's `sh`.
	//
	// --connect-timeout/--max-time on curl: without them a router WAN
	// that stalls mid-connection (seen before on other fetches in this
	// project) hangs this indefinitely -- c.Wait() in logSelfUpdateOutcome
	// never returns, nothing ever gets logged or reported, which is
	// exactly the "goes silent" symptom this bounds. install.sh's own
	// fetch() of the actual .ipk is bounded the same way, separately.
	//
	// The lock (if any) is cleared here, by the detached chain itself,
	// not by this Go process after c.Wait() -- see the SIGPIPE reasoning
	// below for why this process can't be relied on to still be around.
	//
	// In a directory of its own, made for root alone: /tmp is for everybody
	// to write to, and a script with a name that can be worked out ahead of
	// time could be put there first -- as a link, which the download then
	// follows. mkdir fails on a name that is taken, and then nothing is run
	// and nothing removed: what is there is not this run's.
	const tmpDir = "/tmp/keenetic-xray-selfupdate.$$"
	const tmpScript = tmpDir + "/install.sh"
	rmLock := ""
	if h.SelfUpdateLock != "" {
		// Single-quoted: this path is project-controlled (logDir(), or an
		// operator's KEENETIC_XRAY_SELFUPDATE_LOCK override), but embedding
		// any path into a shell string unquoted is worth avoiding on
		// principle -- and single quotes are what actually made this
		// portable enough for the Windows/Git-Bash dev environment's own
		// backslash-heavy t.TempDir() paths in tests to work at all.
		rmLock = "; rm -f '" + h.SelfUpdateLock + "'"
	}
	self := ""
	if _, err := exec.LookPath("curl"); err != nil {
		self, _ = selfExe()
	}
	fetch, fetchEnv := selfUpdateFetch(url, tmpScript, h.Config.Failover.LocalProxy(), self)
	if tag != "" {
		// The release this install.sh is of is the one it installs.
		fetchEnv += "KEENETIC_XRAY_RELEASE_TAG=" + tag + " "
	}
	cmd := "sleep 2; " + selfUpdateChain(tmpDir, fetch, fetchEnv+"sh "+tmpScript, rmLock)
	// See selfUpdateOverallTimeout's own doc comment for why this needs
	// its own fresh, independent deadline rather than reusing whatever
	// ctx Handle was called with (this detached child is meant to
	// outlive the request that started it).
	octx, cancel := context.WithTimeout(context.Background(), selfUpdateOverallTimeout)
	c := exec.CommandContext(octx, "sh", "-c", cmd)
	// An update that the agent runs checks its package, whatever the shell
	// that started this daemon had been told about an install of its own.
	c.Env = envWithout(os.Environ(), "KEENETIC_XRAY_NO_VERIFY")
	// Its own session: packaging/ipk/prerm stops *this* process -- the
	// daemon -- partway through this exact chain (curl -> install.sh ->
	// opkg install -> [prerm runs here] -> postinst -> S99 start); the
	// prerm that runs is the *outgoing* version's, which until 2026-09-27
	// stopped by name via rc.func (PROCS=keenetic-xray). Without this, the
	// child stays in this process's session/group -- one more thing that
	// could reach back and disrupt it beyond the pipe issue below.
	detach(c)
	// Real file, not an in-process bytes.Buffer: with a Buffer, os/exec
	// must open a pipe and run a copy goroutine *in this process*: once
	// prerm kills this process mid-update, that pipe's read end closes,
	// and the next write by anything still in the chain (install.sh,
	// very plausibly opkg itself, both write-heavy) gets SIGPIPE --
	// terminated by default, aborting the chain before postinst ever
	// restarts the daemon. This is the confirmed mechanism behind "the
	// update button kills everything" (2026-09-20 audit). A real file's
	// fd stays valid no matter what happens to this process.
	if h.SelfUpdateLog != "" {
		if f, err := os.OpenFile(h.SelfUpdateLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644); err == nil {
			c.Stdout, c.Stderr = f, f
			defer f.Close() // our copy only -- Start() dups it into the child, which keeps its own independent fd
		}
		// Couldn't open it -- Stdout/Stderr stay nil, which os/exec
		// connects to /dev/null. Still safe (unlike bytes.Buffer), just
		// without a log this run.
	}
	if err := c.Start(); err != nil {
		cancel()
		// Nothing started, so nothing will ever clear these (2026-09-27
		// external review, R-3): the lock turned every retry away for
		// selfUpdateOverallTimeout, and the marker had the next daemon
		// start announce a reinstall that never happened. Only a marker
		// this call wrote: one kept from an earlier update that didn't
		// come up is the operator's rollback point, and it goes back.
		unlock()
		unmark()
		return "", fmt.Errorf("запуск обновления: %w", err)
	}
	// Asked here and not when the chain is through: that is in another
	// goroutine and long after this call has returned.
	program, _ := selfExe()
	go h.logSelfUpdateOutcome(c, cancel, func() {
		if wroteMarker && selfUpdateChangedNothing(octx.Err(), marker.Program, selfupdate.ProgramStamp(program)) {
			unmark()
		}
	})
	// "~2с" used to describe the whole update here -- it's actually only
	// the pause before the download even starts (c's own leading `sleep
	// 2`), not the full cycle (fetch, opkg install/postinst, daemon
	// restart, reconnect). Confirmed live (2026-09-16) that reading "~2с"
	// as the total duration led straight to "it's stuck" before a
	// healthy update had any chance to finish. Deliberately not
	// replacing it with a specific promise like "1-2 минуты" either --
	// that's watchPostUpdate's own outer timeout, not the typical
	// duration, and one live run that genuinely took close to that full
	// window (still unexplained) makes either a short or a long number
	// equally likely to read as wrong.
	return "обновление агента запущено — результат появится в этом же сообщении" + rollbackNote, nil
}

// latestRelease is LatestRelease, bounded, with its answer checked: the tag
// goes into a URL and a shell command.
func (h *RouterHandler) latestRelease(ctx context.Context) (string, error) {
	if h.LatestRelease == nil {
		return "", errors.New("этому агенту не сказали, где смотреть релизы")
	}
	lctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tag, err := h.LatestRelease(lctx)
	if err != nil {
		return "", err
	}
	if !updatecheck.IsVersion(tag) {
		return "", fmt.Errorf("неожиданное имя релиза %q", tag)
	}
	return tag, nil
}

func shellRollbackNote(hasSum bool, lookPath func(string) (string, error)) string {
	var reasons []string
	if !hasSum {
		reasons = append(reasons, "нет SHA-256 предыдущего пакета")
	}
	if _, err := lookPath("sha256sum"); err != nil {
		if _, err := lookPath("openssl"); err != nil {
			reasons = append(reasons, "нет sha256sum и openssl. Установите opkg install coreutils-sha256sum")
		}
	}
	if len(reasons) == 0 {
		return ""
	}
	return " (⚠️ аварийный откат из shell недоступен: " + strings.Join(reasons, ". ") + ")"
}

// selfUpdateFetch is the self-update chain's download of install.sh, as
// a shell list: as is, then IPv4 with a small TLS ClientHello, then --
// when a production xray inbound is available -- through the router's
// own tunnel. The same ladder as install.sh's own fetch() and
// internal/netfetch. env hands install.sh that tunnel for its own
// downloads (KEENETIC_XRAY_FETCH_PROXY), prefixed to its `sh`.
//
// self, when set, is this program, and downloads it all by itself: on a router
// whose owner has removed curl to save 3 MB of flash. install.sh does the same.
func selfUpdateFetch(url, dest string, endpoint *url.URL, self string) (fetch, env string) {
	if self != "" {
		return "'" + self + "' internal fetch " + url + " -o " + dest, ""
	}
	try := func(extra string) string {
		return "curl -fsSL --connect-timeout 10 --max-time 60 " + extra + url + " -o " + dest
	}
	steps := []string{try(""), try("-4 --curves X25519 ")}
	if endpoint != nil {
		proxy := endpoint.String()
		steps = append(steps, try("--proxy "+proxy+" "))
		env = "KEENETIC_XRAY_FETCH_PROXY=" + proxy + " "
	}
	return "{ " + strings.Join(steps, " || ") + "; }", env
}

// envWithout is env without the variable name.
func envWithout(env []string, name string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		return strings.HasPrefix(kv, name+"=")
	})
}

// logSelfUpdateOutcome waits for the detached install.sh run and logs
// what happened. Without this, a curl/opkg failure was previously
// indistinguishable from an update that never ran at all: the bot already
// announces "started" before this goroutine even begins (selfUpdate
// returns as soon as Start succeeds), and the child's stdout/stderr and
// Wait error used to be discarded outright. A *successful* run that goes
// on to restart the daemon is still separately reported by
// watchPostUpdate's own "post-update:" lines on the next process's
// startup -- this only covers the run itself, most usefully the failures
// that never get that far. Like the rest of this function's fate, this
// goroutine only gets to run at all if this process survives long enough
// to see the child finish -- if prerm kills it first, that's fine: the
// child now keeps going regardless (see selfUpdate's own doc comment),
// and the *next* process's watchPostUpdate takes over the reporting job.
//
// failed is called when install.sh did not succeed, before anything is said.
func (h *RouterHandler) logSelfUpdateOutcome(c *exec.Cmd, cancel context.CancelFunc, failed func()) {
	defer cancel() // releases selfUpdateOverallTimeout's context once c.Wait() returns, one way or another
	err := c.Wait()
	if err != nil {
		failed()
	}
	if h.Logf == nil {
		return
	}
	tail := ""
	if h.SelfUpdateLog != "" {
		if b, rerr := os.ReadFile(h.SelfUpdateLog); rerr == nil {
			tail = strings.TrimSpace(string(b))
			if len(tail) > 4<<10 {
				tail = "…" + tail[len(tail)-4<<10:]
			}
		}
	}
	if err != nil {
		h.Logf("self-update: install.sh failed: %v\n%s", err, tail)
		if h.SelfUpdateEvents != nil {
			select {
			case h.SelfUpdateEvents <- Event{
				Kind: "self_update",
				Text: fmt.Sprintf("⚠️ обновление агента не удалось: %v\nПодробности: keenetic-xray logs / 📜 Логи", err),
				Time: time.Now(),
			}:
			default: // buffered chan already holds an unconsumed event -- don't block this goroutine over it
			}
		}
		return
	}
	h.Logf("self-update: install.sh finished (daemon restart, if any, logs separately)\n%s", tail)
}

// ensureCore retries the xray-core install (vendored build, opkg
// fallback). Bounded at 5 min; it holds the agent's poll loop while it
// runs, acceptable for a personal single-router setup. This is the
// "there's no working core" repair path -- it leaves an already-runnable
// binary alone; updateCore is the "replace a working one" path.
func (h *RouterHandler) ensureCore(ctx context.Context) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	flavor, note := h.coreFlavor(h.Config.XrayCoreTag, h.Config.XrayCoreFlavor)
	src, err := h.ensureCore0(cctx, xraycore.Options{
		Dest: h.XrayBinary, Tag: h.Config.XrayCoreTag, Flavor: flavor,
		Smaller: SmallerFlavors(h.Config, h.Config.XrayCoreTag),
		Instead: func(to string, why *xraycore.FlashTightError) {
			note += "\n⚠️ " + SteppedDown(flavor, to, why)
			flavor = to
		},
	})
	if err != nil {
		return "", err
	}
	if v, verr := xraycore.Version(h.XrayBinary); verr == nil {
		return fmt.Sprintf("xray-core готов (%s): %s", src, v) + note, nil
	}
	return fmt.Sprintf("xray-core установлен (%s)", src) + note, nil
}

// ensureCore0 is xraycore.Ensure (unless a test has swapped ensureCoreFn) for
// this router: a downloaded core has to accept the config the daemon writes
// before it replaces the installed one. One that does not, or that this router is
// too small for, is explained in Russian.
func (h *RouterHandler) ensureCore0(ctx context.Context, opts xraycore.Options) (string, error) {
	check := failover.CoreAccepts(ctx, h.Config, h.XrayBinary)
	opts.Accepts, opts.BeforeRemoval = check.Accepts, check.Remember
	ensure := xraycore.Ensure
	if h.ensureCoreFn != nil {
		ensure = h.ensureCoreFn
	}
	src, err := ensure(ctx, opts)
	var refused *xraycore.ConfigRefusedError
	if errors.As(err, &refused) {
		return "", coreRefusedMessage(refused)
	}
	if trouble := CoreTrouble(err); trouble != nil {
		return "", trouble
	}
	return src, err
}

// xrayCoreTag resolves the effective vendored tag for this router.
func (h *RouterHandler) xrayCoreTag() string {
	if h.Config.XrayCoreTag != "" {
		return h.Config.XrayCoreTag
	}
	return xraycore.DefaultTag
}

// CoreVersionLabel shortens an `xray version` line for the status report and
// the setup wizard --
// "Xray 26.3.27 (Xray, ...) 676eaf6 (go1.27 linux/arm64)" -> "Xray 26.3.27" --
// and says so when the running core is one of the small builds.
func CoreVersionLabel(line string) string {
	flavor := xraycore.FlavorOf(line)
	if i := strings.Index(line, " ("); i > 0 {
		line = line[:i]
	}
	if xraycore.IsSmall(flavor) {
		line += " (" + flavorLabel(flavor) + ")"
	}
	return line
}

// flavorLabel is the Russian name of a core flavor for messages; "" (no
// preference) has none.
func flavorLabel(flavor string) string {
	switch flavor {
	case xraycore.FlavorLite:
		return "облегчённое"
	case xraycore.FlavorSuperlite:
		return "супер-лёгкое"
	case xraycore.FlavorFull:
		return "полное"
	}
	return ""
}

// updateCore replaces the xray-core binary and rebinds xray onto it. The
// arguments, in any order: nothing (or "") reinstalls the currently pinned
// tag; "stable" clears the pin back to xraycore.DefaultTag; a "vN.N.N" tag
// switches this router onto it (persisted in config.XrayCoreTag so a later
// self_update keeps it); "lite" / "superlite" / "full" pick the flavor of the
// build and "auto" drops the preference (config.XrayCoreFlavor, persisted the
// same way). A superlite that cannot run this router is refused when asked for.
// Flavor words alone only switch what is not already there -- pressing
// "lite" on a lite core downloads nothing -- while a tag, or no argument at
// all, is an explicit reinstall. Vendored-only -- a missing asset errors rather
// than silently substituting whatever xray-core the Entware feed has; and
// because xraycore.Ensure smoke-tests the download in a temp file before
// swapping it in, a bad fetch leaves the running core untouched.
func (h *RouterHandler) updateCore(ctx context.Context, args []string) (string, error) {
	if h.XrayBinary == "" {
		return "", fmt.Errorf("путь к xray не задан для этого агента")
	}
	want, wantFlavor := h.Config.XrayCoreTag, h.Config.XrayCoreFlavor
	var sawTag, sawFlavor bool
	for _, raw := range args {
		switch a := strings.TrimSpace(raw); a {
		case "":
		case xraycore.FlavorLite, xraycore.FlavorSuperlite, xraycore.FlavorFull:
			wantFlavor, sawFlavor = a, true
		case "auto":
			wantFlavor, sawFlavor = "", true
		case "stable", xraycore.DefaultTag:
			want, sawTag = "", true
		default:
			if !config.ValidXrayCoreTag(a) {
				return "", fmt.Errorf("аргумент %q: нужен тег вида v26.9.8 или \"stable\", либо вариант ядра lite / superlite / full / auto", raw)
			}
			want, sawTag = a, true
		}
	}
	if sawFlavor && wantFlavor == xraycore.FlavorSuperlite {
		if why := SuperliteObstacle(h.Config, want); why != "" {
			return "", fmt.Errorf("супер-лёгкое ядро сюда не подойдёт: %s. Подойдёт облегчённое", why)
		}
	}

	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	fetch, note := h.coreFlavor(want, wantFlavor)
	src, err := h.ensureCore0(cctx, xraycore.Options{
		Dest: h.XrayBinary, Tag: want, Flavor: fetch,
		Force: !sawFlavor || sawTag, Prefer: "vendored",
	})
	if err != nil {
		var tight *xraycore.FlashTightError
		if errors.As(err, &tight) {
			started, err := h.tightCoreSwap(tight, want, wantFlavor, sawTag, sawFlavor)
			if err != nil {
				return "", err
			}
			return started + note, nil
		}
		return "", err // config untouched -- don't record a switch that didn't happen
	}

	if want != h.Config.XrayCoreTag || wantFlavor != h.Config.XrayCoreFlavor {
		h.Config.XrayCoreTag, h.Config.XrayCoreFlavor = want, wantFlavor
		if err := h.saveConfig(); err != nil {
			return "", err
		}
	}

	shown := h.xrayCoreTag()
	if label := flavorLabel(fetch); label != "" {
		shown += ", " + label
	}
	if src == "existing" { // a flavor word that changed nothing on the router
		return fmt.Sprintf("xray-core уже такой, как нужно (%s): ничего не менял", shown) + note, nil
	}
	h.rebindXray(ctx) // the supervised xray is still the old binary until this

	if v, verr := xraycore.Version(h.XrayBinary); verr == nil {
		return fmt.Sprintf("xray-core обновлён (%s, пин %s): %s", src, shown, v) + note, nil
	}
	return fmt.Sprintf("xray-core обновлён (%s, пин %s)", src, shown) + note, nil
}

// InactiveProfileWarning also goes into the post-update notification. Keep it
// short even on a large subscription and leave profile data out of the event.
func InactiveProfileWarning(cfg *config.Config) string {
	for i := range cfg.Profiles {
		if i != cfg.PrimaryIndex && i != cfg.BackupIndex && cfg.Profiles[i].Validate() != nil {
			return fmt.Sprintf("⚠️ Профиль №%d несовместим и исключён из автопереключения. Проверьте список профилей и диагностику.", i)
		}
	}
	return ""
}

func (h *RouterHandler) profileList() string {
	if len(h.Config.Profiles) == 0 {
		return "no profiles configured"
	}
	var b strings.Builder
	for i, p := range h.Config.Profiles {
		marker := ""
		if i == h.Config.PrimaryIndex {
			marker += " [primary]"
		}
		if i == h.Config.BackupIndex {
			marker += " [backup]"
		}
		if p.Validate() != nil {
			marker += " [⚠️ требуется исправление]"
		}
		fmt.Fprintf(&b, "%d: %s -- %s:%d%s\n", i, p.Remark, p.Address, p.Port, marker)
	}
	return b.String()
}

// setSlotSource points one failover slot at its own source -- a raw
// vless:// link or an http(s):// subscription (with an optional selector
// for a multi-profile one). The resolved profile is merged into the pool
// and the slot index repointed; the source is remembered per slot.
func (h *RouterHandler) setSlotSource(ctx context.Context, primary bool, args []string) (string, error) {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return "", fmt.Errorf("нужна vless://, naive+https:// или vpn:// ссылка, либо http(s):// URL")
	}
	src := strings.TrimSpace(args[0])
	selector := ""
	if len(args) > 1 {
		selector = strings.TrimSpace(args[1])
	}

	prof, err := subscription.ResolveSource(ctx, src, selector)
	if err != nil {
		return "", err
	}
	if err := SuperliteRefuses(h.XrayBinary, prof.SuperliteLacks()); err != nil {
		return "", err
	}
	idx := h.Config.UpsertProfile(prof)
	slot := &config.SlotSource{URL: src, Selector: selector, ImportKey: prof.ImportKey()}

	// Never touch the *other* slot's index here: an earlier version
	// mirrored this profile into an empty other slot "so the daemon can
	// run", which quietly overwrote a primary/backup that was merely
	// unset for some unrelated reason (e.g. a subscription refresh that
	// couldn't re-match it) with a copy of whatever was just set --
	// live-reproduced as primary and backup silently ending up on the
	// identical profile. Each slot's source is independent, same as the
	// reference installer's per-slot files: setting one only ever warns
	// about the other, never mutates it.
	word, other := "backup", "primary"
	otherSet := h.slotSet(h.Config.PrimaryIndex)
	if primary {
		word, other = "primary", "backup"
		otherSet = h.slotSet(h.Config.BackupIndex)
		h.Config.PrimaryIndex = idx
		h.Config.PrimarySource = slot
	} else {
		h.Config.BackupIndex = idx
		h.Config.BackupSource = slot
	}
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	h.rebindXray(ctx)

	msg := fmt.Sprintf("%s ← %s", word, prof.Remark)
	// AWG-01: nothing downstream of here (validateAmneziaWG included)
	// checks whether the xray-core binary actually installed can even
	// speak AmneziaWG -- the patch doesn't change the "Xray X.Y.Z"
	// version string a running binary reports, so a plain, unobfuscated
	// vanilla build of the same tag is indistinguishable from a patched
	// one that way. Warn rather than refuse to save: this can't rule out
	// a binary installed or swapped in by hand, and blocking outright on
	// an imperfect signal risks locking out a real, working setup.
	if prof.Protocol == "amneziawg" && !xraycore.SupportsAWG(h.Config.XrayCoreTag) {
		tag := h.Config.XrayCoreTag
		if tag == "" {
			tag = xraycore.DefaultTag
		}
		msg += fmt.Sprintf("\n⚠️ текущий тег ядра (%s) не подтверждён как AmneziaWG-patched — обфускация может незаметно не работать.%s",
			tag, awgCoreAdvice())
	}
	if !otherSet {
		msg += fmt.Sprintf(" (⚠️ %s не задан — демон простаивает, пока не зададите и его)", other)
	}
	return msg, nil
}

// awgCoreAdvice is the "what to switch to" half of the unconfirmed-AWG-core
// warning: the default core when it carries the patch (it does since
// v26.11.9), else the prerelease when that does, else nothing -- never a
// sentence with an empty tag in it.
func awgCoreAdvice() string {
	switch {
	case xraycore.SupportsAWG(xraycore.DefaultTag):
		return fmt.Sprintf(" Переключитесь на стабильное ядро (%s) через ⚙️ Ядро (кнопка «Стабильное»).", xraycore.DefaultTag)
	case xraycore.PrereleaseTag != "" && xraycore.SupportsAWG(xraycore.PrereleaseTag):
		return fmt.Sprintf(" Переключитесь на пререлиз (%s) через ⚙️ Ядро, если ещё не на нём.", xraycore.PrereleaseTag)
	}
	return ""
}

func (h *RouterHandler) slotSet(idx int) bool {
	return idx >= 0 && idx < len(h.Config.Profiles)
}

func (h *RouterHandler) subSetURL(args []string) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("usage: sub_seturl <url>")
	}
	h.Config.Subscription = &config.Subscription{URL: args[0]}
	if err := h.saveConfig(); err != nil {
		return "", err
	}
	return "subscription URL set; run sub_refresh to fetch it", nil
}

func (h *RouterHandler) subRefresh(ctx context.Context) (string, error) {
	rep, err := subscription.RefreshConfig(ctx, h.Config)
	if errors.Is(err, subscription.ErrNothingToRefresh) {
		return "", fmt.Errorf("нет ни подписки, ни источников слотов -- задай sub_seturl или 🔗 Источники")
	}
	if err != nil {
		return "", err
	}

	var b strings.Builder
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "⚠️ %s\n", w)
	}
	if rep.Shared {
		fmt.Fprintf(&b, "подписка: %d профилей\n", rep.Profiles)
	}
	for _, s := range rep.Sources {
		slot := "основной"
		if s.Slot == "backup" {
			slot = "резервный"
		}
		if s.Err != nil {
			fmt.Fprintf(&b, "⚠️ источник (%s): %v\n", slot, s.Err)
			continue
		}
		fmt.Fprintf(&b, "источник (%s) ← %s\n", slot, s.Remark)
	}

	if err := h.saveConfig(); err != nil {
		return "", err
	}
	h.rebindXray(ctx) // profiles may have changed -- restart xray on them now
	if why := SuperliteTrouble(h.Config, h.XrayBinary); why != "" {
		fmt.Fprintf(&b, "⚠️ %s\n", why)
	}

	if b.Len() == 0 {
		return "нечего обновлять", nil
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

// subAuto is /sub_auto: show, or set, how the daemon keeps the subscription
// fresh by itself. The daemon's loop reads the config again at least every ten
// minutes, so there is nothing to signal.
func (h *RouterHandler) subAuto(args []string) (string, error) {
	if len(args) > 1 {
		return "", fmt.Errorf("usage: sub_auto [off|on|<часы 1..%d>]", config.MaxSubscriptionRefreshHours)
	}
	var head string
	if len(args) == 1 && args[0] != "status" {
		if err := h.Config.SetSubscriptionAutoRefresh(args[0]); err != nil {
			return "", err
		}
		if err := h.saveConfig(); err != nil {
			return "", err
		}
		head = "сохранено; демон подхватит это в течение 10 минут\n"
	}
	return head + subscription.AutoStatus(h.Config, subscription.LoadRefreshState(h.SubRefreshStatePath), time.Now(), true), nil
}

func (h *RouterHandler) subSetRole(ctx context.Context, args []string, primary bool) (string, error) {
	word := "backup"
	if primary {
		word = "primary"
	}
	if len(args) != 1 {
		return "", fmt.Errorf("usage: sub_set%s <index>", word)
	}
	idx, err := strconv.Atoi(args[0])
	if err != nil {
		return "", fmt.Errorf("invalid index %q: %w", args[0], err)
	}
	if idx < 0 || idx >= len(h.Config.Profiles) {
		return "", fmt.Errorf("index %d out of range (%d profiles)", idx, len(h.Config.Profiles))
	}
	if err := h.Config.Profiles[idx].Validate(); err != nil {
		return "", fmt.Errorf("профиль №%d нельзя выбрать: %w", idx, err)
	}
	if err := SuperliteRefuses(h.XrayBinary, h.Config.Profiles[idx].SuperliteLacks()); err != nil {
		return "", err
	}

	if primary {
		h.Config.PrimaryIndex = idx
		if h.Config.Subscription != nil {
			h.Config.Subscription.PrimaryKey = h.Config.Profiles[idx].Remark
		}
	} else {
		h.Config.BackupIndex = idx
		if h.Config.Subscription != nil {
			h.Config.Subscription.BackupKey = h.Config.Profiles[idx].Remark
		}
	}

	if err := h.saveConfig(); err != nil {
		return "", err
	}
	h.rebindXray(ctx) // the live slot may now point at a different profile

	return fmt.Sprintf("%s set to profile %d (%s)", word, idx, h.Config.Profiles[idx].Remark), nil
}
