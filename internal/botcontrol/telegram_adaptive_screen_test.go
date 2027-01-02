package botcontrol

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// The bot reads the state out of the router's own text, so the two are tested
// against each other, not against a copy of the wording.
func TestParseAdaptiveShow_ReadsWhatTheRouterWrites(t *testing.T) {
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	show := func() string {
		t.Helper()
		out, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	if st := parseAdaptiveShow(show()); !st.known || st.on || st.names {
		t.Errorf("off: %+v", st)
	}
	h.Config.L7SNI.Enabled = true
	if st := parseAdaptiveShow(show()); !st.known || st.on || !st.names {
		t.Errorf("off, the names on: %+v", st)
	}
	h.Config.AdaptiveRoute.Enabled = true
	on := show()
	if st := parseAdaptiveShow(on); !st.known || !st.on || st.noRule || st.count != -1 || !st.best || st.tuned != "" {
		t.Errorf("on, off the router: %+v", st)
	}
	h.Config.L7SNI.Enabled, h.Config.AdaptiveRoute.OKTTLHours = false, 24
	if st := parseAdaptiveShow(show()); !st.on || st.best || st.tuned != "TTL 24 ч, узнавание сайтов по имени (L7 SNI) откл" {
		t.Errorf("on, not as recommended: %+v", st)
	}
	// the lines that only a router adds
	busy := on + "\nLAN: br0 (192.168.1.0/24)\nREDIRECT: активен" +
		adaptiveActivityText(adaptiveroute.Tally{Total: 79, Confirmed: 67, Block: 1, L7SNI: 11}, sampleStats(), 2)
	if st := parseAdaptiveShow(busy); !st.on || st.noRule || st.count != 79 {
		t.Errorf("on, 79 addresses: %+v", st)
	}
	empty := on + adaptiveActivityText(adaptiveroute.Tally{}, adaptiveroute.StatsSnapshot{}, 0)
	if st := parseAdaptiveShow(empty); st.count != 0 {
		t.Errorf("on, nothing redirected: %+v", st)
	}
	if st := parseAdaptiveShow(on + "\n" + adaptiveShowNoRule + " (нужны 🩺 Doctor/реконсиляция)"); !st.on || !st.noRule {
		t.Errorf("on, no rule: %+v", st)
	}

	for _, out := range []string{"", "неизвестное действие adrt_show"} {
		if st := parseAdaptiveShow(out); st.known {
			t.Errorf("%q was read as a state: %+v", out, st)
		}
	}
}

func TestAdaptiveScreen_OffersWhatFitsTheState(t *testing.T) {
	const on, off = "act:adrt_on:home", "act:adrt_off:home"
	for _, c := range []struct {
		name    string
		st      adaptiveState
		text    []string
		buttons []string
		absent  []string
	}{
		{"off", adaptiveState{known: true, count: -1},
			[]string{"⛔ Выключена", "одной кнопкой"},
			[]string{on, "router:home"}, []string{off, "adxO:home", "adxX:home", "adxA:home", "adxQ:home"}},
		{"off, L7 SNI on by itself", adaptiveState{known: true, names: true, count: -1},
			[]string{"⛔ Выключена", "L7 SNI (узнавание сайтов по имени) при этом включён"},
			[]string{on, "adxQ:home", "router:home"}, []string{off, "adxO:home"}},
		{"on", adaptiveState{known: true, on: true, count: 79},
			[]string{"✅ Работает. Адресов в туннеле сейчас: 79.", "Что в туннеле"},
			[]string{off, "adxO:home", "adxX:home", "adxA:home", "router:home"}, []string{on}},
		{"on, nothing yet", adaptiveState{known: true, on: true},
			[]string{"✅ Работает", "пусто"}, []string{off, "adxO:home"}, []string{on}},
		{"on, as recommended", adaptiveState{known: true, on: true, count: 79, best: true},
			[]string{"✅ Работает", "менять ничего не нужно"}, []string{off, "adxA:home"}, []string{on}},
		{"on, not as recommended", adaptiveState{known: true, on: true, count: 79, tuned: "TTL 24 ч"},
			[]string{"✅ Работает", "отличаются от рекомендуемых: TTL 24 ч."}, []string{on, off, "adxO:home", "adxA:home"}, nil},
		{"just switched on", adaptiveState{known: true, on: true, count: -1},
			[]string{"✅ Включена."}, []string{off, "adxO:home"}, []string{on}},
		{"on without the rule", adaptiveState{known: true, on: true, noRule: true, count: 5},
			[]string{"⚠️ Включена, но пока не действует", "Doctor"}, []string{off, "adxA:home"}, []string{on}},
		{"not known", adaptiveState{},
			[]string{"Не удалось узнать"}, []string{on, off, "adrt:home", "router:home"}, []string{"adxA:home"}},
	} {
		text := adaptiveScreenText("home", c.st, "")
		for _, want := range c.text {
			if !strings.Contains(text, want) {
				t.Errorf("%s: the text lacks %q:\n%s", c.name, want, text)
			}
		}
		cb := callbacks(adaptiveScreenKB("home", c.st))
		for _, want := range c.buttons {
			if !cb[want] {
				t.Errorf("%s: no button %q: %v", c.name, want, cb)
			}
		}
		for _, not := range c.absent {
			if cb[not] {
				t.Errorf("%s: button %q does not belong there: %v", c.name, not, cb)
			}
		}
	}
	if got := adaptiveScreenText("home", adaptiveState{known: true, on: true, noRule: true, count: 5}, ""); strings.Contains(got, "Работает") {
		t.Errorf("claims to work without its rule:\n%s", got)
	}
}

func TestAdaptiveScreen_IsOnTheRouterCard(t *testing.T) {
	if !callbacks(routerCardKB("home"))["adrt:home"] {
		t.Error("the router card has no way into adaptive routing")
	}
	if callbacks(portsTransportScreenKB("home"))["adrt:home"] {
		t.Error("the ports screen still has the button too")
	}
}

func TestAdaptiveMore_HasTheSettings(t *testing.T) {
	cb := callbacks(adaptiveMoreKB("home"))
	for _, want := range []string{"adttl:home:6", "adblk:home:-1", "adwid:home:18", "adchk:home:on", "adchk:home:off", "adnam:home:on", "adnam:home:off",
		"adxQ:home", "act:adrt_flush:home", "adxA:home", "adrt:home"} {
		if !cb[want] {
			t.Errorf("no button %q: %v", want, cb)
		}
	}
	if cb["act:l7sni_on:home"] || cb["act:l7sni_off:home"] {
		t.Errorf("the L7 switches have their own screen: %v", cb)
	}
	text := adaptiveMoreText("home", "")
	for _, want := range []string{"TTL", "Блок", "Потолок", "Проверка напрямую", "Помнить сайты", "L7 SNI и QUIC", "Очистить список",
		"transport adaptive list", "explain", "/why home"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q", want)
		}
	}

	// It opens with the router's whole answer on top, and must fit one message.
	h := &RouterHandler{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "c.json")}
	h.Config.AdaptiveRoute.Enabled, h.Config.L7SNI.Enabled, h.Config.L7SNI.QUIC = true, true, config.L7SNIQUICAct
	show, err := h.Handle(context.Background(), Command{Action: ActionAdaptiveRouteShow})
	if err != nil {
		t.Fatal(err)
	}
	stats := sampleStats()
	stats.Sites = 512
	for i := range stats.Hour {
		stats.Hour[i], stats.Day[i] = 1000, 10000
	}
	show += "\nLAN: br0 (192.168.100.0/24)\n" + adaptiveShowNoRule + " (нужны 🩺 Doctor/реконсиляция)" +
		"\nQUIC (UDP/443): правило не поставилось (" + strings.Repeat("x", 200) + ") — к таким адресам QUIC ждёт таймаут клиента" +
		adaptiveActivityText(adaptiveroute.Tally{Total: 612, Probation: 100, Confirmed: 200, Block: 12, L7SNI: 100, Named: 100, Unknown: 100}, stats, 512)
	if n := len([]rune(adaptiveMoreText(strings.Repeat("a", maxRouterIDLen), show))); n > telegramTextLimit-100 {
		t.Errorf("⚙️ Дополнительно is %d runes with the router's answer on top, limit %d", n, telegramTextLimit)
	}
}

// adaptiveBot is a bot with one router and a message to press buttons on.
func adaptiveBot(t *testing.T, resultTimeout time.Duration) (*fakeTelegram, *Store, int) {
	t.Helper()
	srv, fake := newFakeTelegram(t)
	store := newBotStore(t)
	mustRegister(t, store, "home")
	bot := &TelegramBot{Token: "t", AllowedChats: map[int64]bool{1: true}, Store: store, APIBase: srv.URL, ResultTimeout: resultTimeout}
	runBotInBackground(t, bot)
	fake.push(1, "/menu")
	fake.waitForReply(t, 3*time.Second)
	return fake, store, fake.lastSent(t).MessageID
}

func wantCommand(t *testing.T, seen <-chan Command, action string, args ...string) {
	t.Helper()
	select {
	case cmd := <-seen:
		if cmd.Action != action || strings.Join(cmd.Args, " ") != strings.Join(args, " ") {
			t.Errorf("the router was asked for %s %v, want %s %v", cmd.Action, cmd.Args, action, args)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the router was never asked for %s", action)
	}
}

// The whole of it: open the screen, one press switches everything on, one off.
func TestTelegramBot_AdaptiveScreenOneButton(t *testing.T) {
	fake, store, msgID := adaptiveBot(t, 3*time.Second)
	seen := answerCommands(t, store, "home", []Result{
		{Output: adaptiveShowOff + "\n🔍 L7 SNI: выкл"},
		{Output: "Адаптивная маршрутизация включена, программа на роутере перезапускается…\n✅ поставил ipset — список адресов"},
		{Output: "Адаптивная маршрутизация выключена"},
	})

	fake.pushCallback(1, msgID, "adrt:home")
	fake.waitForEditContaining(t, 3*time.Second, "⛔ Выключена.")
	if e := fake.lastEdit(t); !e.hasButton("act:adrt_on:home") || e.hasButton("act:adrt_off:home") {
		t.Fatalf("buttons while off = %v", e.Buttons)
	}
	wantCommand(t, seen, ActionAdaptiveRouteShow)

	fake.pushCallback(1, msgID, "act:adrt_on:home")
	text := fake.waitForEditContaining(t, 3*time.Second, "✅ Включена.")
	if !strings.Contains(text, "поставил ipset") {
		t.Errorf("the router's answer is gone:\n%s", text)
	}
	if e := fake.lastEdit(t); !e.hasButton("act:adrt_off:home") || !e.hasButton("adxO:home") || e.hasButton("act:adrt_on:home") {
		t.Errorf("buttons after switching on = %v", e.Buttons)
	}
	wantCommand(t, seen, ActionAdaptiveRouteOn)

	fake.pushCallback(1, msgID, "act:adrt_off:home")
	fake.waitForEditContaining(t, 3*time.Second, "Адаптивная маршрутизация выключена")
	if e := fake.lastEdit(t); !e.hasButton("act:adrt_on:home") || e.hasButton("act:adrt_off:home") {
		t.Errorf("buttons after switching off = %v", e.Buttons)
	}
	wantCommand(t, seen, ActionAdaptiveRouteOff)
}

// A refusal does not say how the switch stands now, so the router is asked, and
// the reason stays on top of the answer.
func TestTelegramBot_AdaptiveScreenAfterARefusal(t *testing.T) {
	fake, store, msgID := adaptiveBot(t, 3*time.Second)
	seen := answerCommands(t, store, "home", []Result{
		{Err: "не удалось установить ipset"},
		{Output: adaptiveShowOff},
	})
	fake.pushCallback(1, msgID, "act:adrt_on:home")
	text := fake.waitForEditContaining(t, 3*time.Second, "⛔ Выключена.")
	if !strings.HasPrefix(text, "⚠️ не удалось установить ipset") {
		t.Errorf("the reason should head the screen:\n%s", text)
	}
	if !fake.lastEdit(t).hasButton("act:adrt_on:home") {
		t.Errorf("no way to try again: %v", fake.lastEdit(t).Buttons)
	}
	wantCommand(t, seen, ActionAdaptiveRouteOn)
	wantCommand(t, seen, ActionAdaptiveRouteShow)
}

// A router that is away: nothing is claimed about the state, and the switch can
// be pressed all the same -- the command waits for the router.
func TestTelegramBot_AdaptiveScreenWithoutAnAnswer(t *testing.T) {
	fake, _, msgID := adaptiveBot(t, 200*time.Millisecond)
	fake.pushCallback(1, msgID, "adrt:home")
	text := fake.waitForEditContaining(t, 3*time.Second, "Не удалось узнать")
	if strings.Contains(text, "Выключена") || strings.Contains(text, "Работает") {
		t.Errorf("claims a state:\n%s", text)
	}
	if e := fake.lastEdit(t); !e.hasButton("act:adrt_on:home") || !e.hasButton("act:adrt_off:home") || !e.hasButton("adrt:home") {
		t.Errorf("buttons = %v", e.Buttons)
	}

	fake.pushCallback(1, msgID, "act:adrt_off:home")
	text = fake.waitForEditContaining(t, 3*time.Second, "роутер ещё не ответил")
	if strings.Contains(text, "Выключена") {
		t.Errorf("claims that it is off already:\n%s", text)
	}
}

// Every button of ⚙️ Дополнительно comes back to it, with the answer on top; they
// used to end on the router card.
func TestTelegramBot_AdaptiveSettingsStayOnTheirScreen(t *testing.T) {
	fake, store, msgID := adaptiveBot(t, 3*time.Second)
	const screen = "⚙️ Дополнительно — home"
	presses := []struct {
		data, action string
		args         []string
		answer       string
	}{
		{"adxA:home", ActionAdaptiveRouteShow, nil, adaptiveShowOn + " — xray :12080"},
		{"act:adrt_show:home", ActionAdaptiveRouteShow, nil, adaptiveShowOn + " — xray :12081"}, // from an old message
		{"adttl:home:12", ActionAdaptiveRouteSetTTL, []string{"12"}, "TTL подтверждённых адресов: 12ч"},
		{"adblk:home:-1", ActionAdaptiveRouteSetBlockThreshold, []string{"-1"}, "укрупнение блоков отключено"},
		{"adwid:home:20", ActionAdaptiveRouteSetKnownRangeWidth, []string{"20"}, "потолок расширения блока: /20"},
		{"adchk:home:off", ActionAdaptiveRouteSetCheck, []string{"off"}, "проверка прямого пути: выкл"},
		{"adnam:home:off", ActionAdaptiveRouteNames, []string{"off"}, "память на сайты: выкл"},
		{"act:adrt_flush:home", ActionAdaptiveRouteFlush, nil, "Список перенаправляемых адресов очищен"},
	}
	var answers []Result
	for _, p := range presses {
		answers = append(answers, Result{Output: p.answer})
	}
	seen := answerCommands(t, store, "home", answers)
	for _, p := range presses {
		fake.pushCallback(1, msgID, p.data)
		text := fake.waitForEditContaining(t, 3*time.Second, p.answer)
		if !strings.HasPrefix(text, p.answer) || !strings.Contains(text, screen) {
			t.Errorf("%s: want the answer on top of the screen:\n%s", p.data, text)
		}
		if e := fake.lastEdit(t); !e.hasButton("adttl:home:6") || !e.hasButton("adrt:home") {
			t.Errorf("%s: buttons = %v", p.data, e.Buttons)
		}
		wantCommand(t, seen, p.action, p.args...)
	}
}

// The state arrives when the router polls. An operator who has gone Back by then
// keeps the screen they are on.
func TestTelegramBot_LateAdaptiveStateDoesNotRedrawAScreenTheOperatorLeft(t *testing.T) {
	fake, store, msgID := adaptiveBot(t, 5*time.Second)
	polls(t, store, "home")
	fake.pushCallback(1, msgID, "adrt:home")
	fake.waitForEditContaining(t, 3*time.Second, "спрашиваю роутер")
	fake.pushCallback(1, msgID, "routers")
	fake.waitFor(t, 3*time.Second, "the list of routers", func() string {
		if text := fake.lastEdit(t).Text; !strings.Contains(text, "спрашиваю роутер") {
			return text
		}
		return ""
	})

	seen := answerCommands(t, store, "home", []Result{{Output: adaptiveShowOn}})
	wantCommand(t, seen, ActionAdaptiveRouteShow)
	time.Sleep(400 * time.Millisecond)
	if text := fake.lastEdit(t).Text; strings.Contains(text, "Адаптивная маршрутизация — home") {
		t.Errorf("the late answer replaced the screen the operator was on:\n%s", text)
	}
}

func TestTelegramBot_AdaptiveButtonsOfAnUnknownRouter(t *testing.T) {
	fake, store, msgID := adaptiveBot(t, time.Second)
	for _, data := range []string{"adrt:nope", "act:adrt_on:nope", "adttl:nope:6", "adxA:nope", "adxM:nope"} {
		fake.pushCallback(1, msgID, "help")
		fake.waitForText(t, 1, msgID, "/add_router")
		fake.pushCallback(1, msgID, data)
		fake.waitForText(t, 1, msgID, "нет такого роутера: nope")
	}
	if cmd, _ := store.Dequeue("nope"); cmd != nil {
		t.Errorf("queued %s for a router that does not exist", cmd.Action)
	}
}
