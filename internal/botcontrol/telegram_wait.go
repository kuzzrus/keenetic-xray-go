package botcontrol

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// lateAnswer is how long the bot goes on waiting for a command that was not
// answered while its screen or its reply was waiting for it.
const lateAnswer = 24 * time.Hour

// origin is what the operator did that something is being done for: a tap on a
// button of message msg, or a message of their own (msg 0). It travels in the
// context, so that what comes of it finds its way whenever it is ready.
type origin struct {
	chat int64
	msg  int
	tap  uint64 // see screenSeq
}

type originKey struct{}

func withOrigin(ctx context.Context, o origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

// stay is ctx for a message that belongs to a job and not to a tap: a second tap
// on it does not mean that the operator has gone elsewhere.
func stay(ctx context.Context) context.Context {
	o, ok := ctx.Value(originKey{}).(origin)
	if !ok {
		return ctx
	}
	return withOrigin(ctx, origin{chat: o.chat})
}

// left reports whether message msgID has been taken to another screen since the tap
// that ctx is about.
func (b *TelegramBot) left(ctx context.Context, chatID int64, msgID int) bool {
	o, ok := ctx.Value(originKey{}).(origin)
	return ok && o.msg != 0 && o.msg == msgID && o.chat == chatID && b.screens.current(chatID, msgID) != o.tap
}

// views are the actions that change nothing on the router. An answer is good for as
// long as somebody looks at the screen that asked, so they are not left waiting for
// a router that is away.
var views = map[string]bool{
	ActionStatus: true, ActionDoctor: true, ActionProfileList: true, ActionSubList: true,
	ActionProxy0Show: true, ActionFailoverShow: true, ActionWatchdogShow: true, ActionWatchdogLog: true,
	ActionDaemonLog: true, ActionRoutesList: true, ActionRoutesShow: true, ActionRoutesNames: true,
	ActionRoutesManual: true, ActionRoutesScan: true, ActionRoutesPresetList: true,
	ActionWGTransportShow: true, ActionTunTransportShow: true, ActionAdaptiveRouteShow: true,
	ActionAdaptiveRouteList: true, ActionAdaptiveRouteExcluded: true, ActionL7SNIStats: true, ActionL7SNIShow: true,
	ActionExplain: true, ActionDNSShow: true, ActionDNSTest: true, ActionDNSTestTop: true,
	ActionAddonList: true, ActionAddonShow: true, ActionAddonStatus: true, ActionDiag: true, ActionRCIShow: true,
}

// sentCommand is a command that the bot has queued for a router.
type sentCommand struct {
	routerID, id, action string
	at                   time.Time
	view                 bool
}

// unanswered is what a screen says when the answer has not come in time.
func (c sentCommand) unanswered() string {
	if c.view {
		return "⌛ роутер не ответил"
	}
	return "⌛ роутер ещё не ответил — ответ пришлю отдельным сообщением"
}

var errRouterOffline = errors.New("🔴 роутер офлайн, спросить его сейчас нельзя")

// errStopped is enqueue's refusal once the bot's grace after a stop is over.
var errStopped = errors.New("сервер останавливается, команда роутеру не отправлена — повторите её позже")

// notQueued is what a screen says when enqueue has failed.
func notQueued(err error) string {
	if errors.Is(err, errRouterOffline) {
		return err.Error()
	}
	return "не поставлено в очередь: " + err.Error()
}

// enqueue queues a command for a router, unless it only asks for something and the
// router is away.
func (b *TelegramBot) enqueue(routerID, action string, args []string) (sentCommand, error) {
	if action == ActionProxy0Config && len(args) == 2 && args[1] != "" {
		action = ActionProxy0Move
	}
	cmd := sentCommand{routerID: routerID, action: action, at: time.Now(),
		view: views[action] || action == ActionAdaptiveRouteNames && len(args) == 0}
	if cmd.view && b.Store.HasRouter(routerID) && !routerOnline(b.Store.LastPollAt(routerID)) {
		return cmd, errRouterOffline
	}
	// A message taken for handling a moment before the grace ran out gets here
	// after it: the command would go to the router with nobody left to wait
	// for the answer, or to say that it went.
	if b.work != nil && b.work.Err() != nil {
		return cmd, errStopped
	}
	var err error
	cmd.id, err = b.Store.Enqueue(routerID, action, args)
	return cmd, err
}

// Keep the original result in the store and never retry with an unchecked command.
func transportAnswer(cmd sentCommand, res *Result) *Result {
	switch cmd.action {
	case ActionSetInbound, ActionProxy0Off, ActionProxy0Move, ActionWGTransportOff, ActionTunTransportOff:
		if res != nil && strings.Contains(res.Err, "unknown action") {
			reply := *res
			reply.Err = "Агент на роутере не поддерживает эту команду. Обновите агент и повторите действие."
			return &reply
		}
	}
	return res
}

// await waits for the answer to cmd, for a screen or a reply. One that comes later,
// or after the operator has gone to another screen, is sent as a message of its own:
// a change on a router must not go through, or fail, unnoticed. A question that got
// no answer is taken back.
func (b *TelegramBot) await(ctx context.Context, cmd sentCommand, wait time.Duration) (*Result, bool) {
	res, ok := b.Store.AwaitResult(ctx, cmd.routerID, cmd.id, wait)
	res = transportAnswer(cmd, res)
	o, known := ctx.Value(originKey{}).(origin)
	switch {
	case cmd.view:
		if !ok {
			b.Store.Withdraw(cmd.routerID, cmd.id)
		}
	case !known:
	case ok:
		if b.left(ctx, o.chat, o.msg) {
			b.sendAnswer(ctx, o.chat, cmd, res)
		}
	default:
		b.inBackground(o.chat, func() {
			if res, ok := b.Store.AwaitResult(ctx, cmd.routerID, cmd.id, lateAnswer); ok {
				b.sendAnswer(ctx, o.chat, cmd, transportAnswer(cmd, res))
			}
		})
	}
	return res, ok
}

// sendAnswer sends the answer to cmd as a message of its own.
func (b *TelegramBot) sendAnswer(ctx context.Context, chatID int64, cmd sentCommand, res *Result) {
	if cmd.action == ActionSelfUpdate && (res.Err == "" || res.lost) {
		return // how it went is an event of its own: notifySelfUpdate
	}
	b.sendMessage(ctx, chatID, fmt.Sprintf("📬 %s — ответ на команду %s, отправленную %s назад:\n\n%s",
		b.routerLabel(cmd.routerID), cmd.action, shortDur(time.Since(cmd.at)), answerHead(res)))
}

// enqueueAndWait queues one command and waits up to resultTimeout for the answer,
// not at all if the router is away: the command stays queued for when it is back.
// answered is false if there is none so far, and errText then says why; for an
// answer, errText is Result.Err. The dialogs use this to chain steps.
func (b *TelegramBot) enqueueAndWait(ctx context.Context, routerID, action string, args []string) (out string, answered bool, errText string) {
	cmd, err := b.enqueue(routerID, action, args)
	switch {
	case errors.Is(err, errRouterOffline):
		return "", false, err.Error()
	case err != nil:
		return "", false, "не удалось поставить команду в очередь: " + err.Error()
	}
	wait := b.resultTimeout()
	offline := !routerOnline(b.Store.LastPollAt(routerID))
	if offline {
		wait = 0
	}
	res, ok := b.await(ctx, cmd, wait)
	switch {
	case ok:
		return res.Output, true, res.Err
	case cmd.view:
		return "", false, cmd.unanswered()
	case offline:
		return "", false, "🔴 роутер офлайн — команда в очереди, выполнится, когда он снова выйдет на связь. Ответ пришлю сюда."
	case b.Store.Queued(routerID, cmd.id):
		return "", false, "⏳ команда ещё в очереди: роутер, похоже, занят предыдущей. Ответ пришлю сюда."
	}
	return "", false, "⏳ роутер взял команду, но ещё не закончил. Ответ пришлю сюда."
}

// routerLabel is a router's name and id for a message.
func (b *TelegramBot) routerLabel(routerID string) string {
	if name := b.Store.NameFor(routerID); name != "" {
		return name + " (" + routerID + ")"
	}
	return routerID
}

// waitingMessage is a message, and the dialog that was open when it came, or nil.
type waitingMessage struct {
	msg    tgMessage
	dialog *wizState
}

// inTurn has the messages of one chat handled one after the other, but not in the
// loop that fetches the updates: a command may have to wait for a router, and the
// buttons, in this chat and in others, must work meanwhile. A button may open
// another dialog while a message waits, so the one it was written for is noted now.
func (b *TelegramBot) inTurn(ctx context.Context, msg tgMessage) {
	chatID := msg.Chat.ID
	b.wizardMu.Lock()
	st := b.wizards[chatID]
	b.wizardMu.Unlock()
	b.laneMu.Lock()
	defer b.laneMu.Unlock()
	waiting, busy := b.lanes[chatID]
	if b.lanes == nil {
		b.lanes = map[int64][]waitingMessage{}
	}
	b.lanes[chatID] = append(waiting, waitingMessage{msg, st})
	if busy {
		return
	}
	b.answers.begin()
	go func() {
		defer b.answers.end()
		for {
			b.laneMu.Lock()
			waiting := b.lanes[chatID]
			// Nothing more is begun once the bot's grace after a stop is over
			// (answerContext): what is still waiting its turn then would be
			// handled on a context that has ended -- a command put into a
			// router's queue with nobody left to wait for the answer, or to
			// say that it was put there.
			if len(waiting) == 0 || ctx.Err() != nil {
				delete(b.lanes, chatID)
				b.laneMu.Unlock()
				return
			}
			b.lanes[chatID] = waiting[1:]
			b.laneMu.Unlock()
			func() {
				defer b.survive(chatID)
				b.handleMessage(withOrigin(ctx, origin{chat: chatID}), waiting[0].msg, waiting[0].dialog)
			}()
		}
	}()
}

// heardText is a router's state for a list: when it was last heard from.
func heardText(r RouterInfo) string {
	var s string
	switch ago := shortDur(time.Since(r.LastPollAt)); {
	case r.LastPollAt.IsZero():
		s = "ещё не подключался"
	case routerOnline(r.LastPollAt):
		s = "на связи, poll " + ago + " назад"
	default:
		s = "молчит " + ago
	}
	if r.Pending > 0 {
		s += fmt.Sprintf(", в очереди: %d", r.Pending)
	}
	return s
}

// isCommandLine reports whether text is one of the bot's commands. An RCI token may
// begin with a slash as well.
func isCommandLine(text string) bool {
	fields := strings.Fields(text)
	if len(fields) == 0 || !strings.HasPrefix(text, "/") {
		return false
	}
	cmd := normalizeCommand(fields[0])
	return len(fields) > 1 || len(cmd) < 16 || strings.Contains(helpText, "\n"+cmd+" ")
}
