package botcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// This file is about the copy of the server's settings, the file that moves the bot to
// another server: handing it out, and taking it in on the new one. That goes through
// the chat, which is what the two servers have in common, and which is still there when
// the old one is not.

// SettingsCopy makes and takes that file: what a server is made of besides its routers
// is up to the program. The texts are for the chat.
type SettingsCopy interface {
	Make(ctx context.Context) (file []byte, err error)
	// Plan says what Restore would do with the file. If ask is false, that is nothing.
	Plan(ctx context.Context, file []byte) (text string, ask bool, err error)
	// Restore does it. If then is not nil, it is to be called once the chat has been
	// told: it restarts the server.
	Restore(ctx context.Context, file []byte) (text string, then func(), err error)
}

// ErrNotACopy is what Plan says of a file of another kind.
var ErrNotACopy = errors.New("not a copy of the server's settings")

const (
	serverInstall = "curl -fsSL https://raw.githubusercontent.com/kuzzrus/keenetic-xray-go/main/server-install.sh | sudo sh"
	// StopServer is the command that ends a server for good.
	StopServer = "sudo systemctl disable --now keenetic-xray-control-server"
)

// copyOffer is a file that waits for a yes.
type copyOffer struct {
	id      string
	file    []byte
	text    string // what the yes would be to
	running bool
}

func (b *TelegramBot) copyScreen(chatID int64) (string, inlineKeyboard) {
	const title = "💾 Копия настроек сервера\n\n"
	n := len(b.Store.Routers())
	if n == 0 {
		return title + "Роутеров на этом сервере ещё нет, так что копировать нечего.\n\n" +
			"Переезжаешь со старого сервера? Пришли сюда файл с копией его настроек, и я их восстановлю.", backKB("menu")
	}
	text := title + "С ней бота можно перенести на другой сервер, и роутеры не придётся подключать заново. " +
		"Сделай её заранее: если сервер пропадёт, взять эти настройки будет неоткуда.\n\n" +
		fmt.Sprintf("В файле: роутеры (%d) с их ключами, адрес и сертификаты сервера, чаты с доступом к боту. ", n) +
		"Токена бота там нет, его всегда покажет @BotFather.\n\n" +
		"⚠️ С этим файлом можно выдать себя за твой сервер, поэтому никому его не пересылай."
	if chatID < 0 {
		text += " Здесь его увидят все участники группы: лучше открой /menu в личном чате с ботом."
	}
	text += "\n\nДобавишь роутер — сделай новую копию: в старой его нет."
	return text, inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "📤 Прислать файл", CallbackData: "cpysend"}},
		{{Text: "⬅️ Назад", CallbackData: "menu"}},
	}}
}

// copyCaption is what to do with the file. It is needed when the server that has
// written it is gone, so it must not take anything for known.
func (b *TelegramBot) copyCaption(chatID int64, now time.Time) string {
	last := "На каждом роутере выполни строку, которую даст бот: 📡 Роутеры → роутер → 📦 Установка агента."
	if u, err := url.Parse(b.serverURL()); err == nil && net.ParseIP(u.Hostname()) == nil {
		last = "Поменяй A-запись домена " + u.Hostname() + " на адрес нового сервера."
		if n := len(b.dialAnIP()); n > 0 {
			last += fmt.Sprintf(" Роутерам, подключённым по IP (%d), нужна ещё строка из 📦 Установка агента.", n)
		}
	}
	return fmt.Sprintf("💾 Настройки сервера бота, %s. Роутеров: %d.\n\n"+
		"Переезд на новый сервер:\n"+
		"1. Выключи старый, если он ещё работает:\n%s\n"+
		"2. На новом поставь программу. Токен бота прежний, chat ID — %d.\n%s\n"+
		"3. Нажми кнопку под этим файлом. Если бот другой, перешли файл ему.\n"+
		"4. %s\n\n"+
		"⚠️ Внутри ключи роутеров: никому не пересылай.",
		now.Format("02.01.2006"), len(b.Store.Routers()), StopServer, chatID, serverInstall, last)
}

// dialAnIP returns the names of the routers that do not look for the server by a
// domain: an A record does not move these.
func (b *TelegramBot) dialAnIP() []string {
	var names []string
	for _, r := range b.Store.Routers() {
		host, _, err := net.SplitHostPort(r.Dials)
		if err != nil { // the port of https is left out
			host = strings.Trim(r.Dials, "[]")
		}
		if net.ParseIP(host) != nil {
			names = append(names, shortName(r))
		}
	}
	return names
}

func (b *TelegramBot) handleCopyCallback(ctx context.Context, cb tgCallbackQuery, data string) bool {
	if b.Settings == nil {
		return false
	}
	chatID := cb.Message.Chat.ID
	what, id, _ := strings.Cut(data, ":")
	switch what {
	case "cpy":
		text, kb := b.copyScreen(chatID)
		b.editCB(ctx, cb, text, kb)
	case "cpysend":
		b.inBackground(chatID, func() { b.sendCopy(ctx, cb) })
	case "cpyread":
		b.inBackground(chatID, func() { b.readSentCopy(ctx, cb.Message) })
	case "cpyyes":
		b.inBackground(chatID, func() { b.restoreCopy(ctx, cb, id) })
	case "cpyno":
		if offer, busy := b.takeOffer(chatID, id); !busy {
			b.dropOffer(chatID, offer)
			b.editCB(ctx, cb, "Ничего не изменено.", backKB("menu"))
		}
	default:
		return false
	}
	return true
}

func (b *TelegramBot) sendCopy(ctx context.Context, cb tgCallbackQuery) {
	chatID, now := cb.Message.Chat.ID, time.Now()
	file, err := b.Settings.Make(ctx)
	if err == nil {
		err = b.sendDocument(ctx, chatID, "keenetic-xray-server-"+now.Format("2006-01-02")+".json", file, b.copyCaption(chatID, now),
			inlineKeyboard{InlineKeyboard: [][]inlineButton{{{Text: "♻️ Восстановить из этой копии", CallbackData: "cpyread"}}}})
	}
	if err != nil {
		b.logger().Printf("telegram: copy of the settings: %s", b.scrubToken(err))
		b.editCB(ctx, cb, "⚠️ Копия не получилась: "+b.scrubToken(err), backKB("cpy"))
		return
	}
	text := "✅ Копия отправлена в этот чат. Как ей пользоваться, написано под файлом."
	if u, err := url.Parse(b.serverURL()); err == nil && net.ParseIP(u.Hostname()) == nil {
		if names := b.dialAnIP(); len(names) > 0 {
			text += "\n\n⚠️ По IP-адресу, а не по домену, подключены: " + strings.Join(names, ", ") + ". При переезде сами они новый сервер не найдут. " +
				"Чтобы перевести роутер на домен, выполни на нём строку, которую даёт бот: 📡 Роутеры → роутер → 📦 Установка агента."
		}
	}
	b.editCB(ctx, cb, text, backKB("menu"))
}

// takeFile is for a file that no dialog has asked for.
func (b *TelegramBot) takeFile(ctx context.Context, chatID int64, doc *tgDocument) {
	if b.Settings != nil {
		file, err := b.downloadFile(ctx, doc.FileID)
		if err != nil {
			b.sendMessage(ctx, chatID, "⚠️ Файл не скачался: "+b.scrubToken(err))
			return
		}
		if b.offerCopy(ctx, chatID, file) {
			return
		}
	}
	b.sendMessage(ctx, chatID, "файл принимается только как источник профиля: сначала 🔗 Источники → выбери слот, потом пришли .conf.")
}

// readSentCopy is for the button under a file that the bot has sent, this server or
// another one.
func (b *TelegramBot) readSentCopy(ctx context.Context, msg *tgMessage) {
	doc, err := msg.Document, error(nil)
	if doc == nil {
		doc, err = b.documentOf(ctx, msg.Chat.ID, msg.MessageID)
	}
	var file []byte
	if err == nil {
		file, err = b.downloadFile(ctx, doc.FileID)
	}
	if err != nil {
		b.logger().Printf("telegram: copy of the settings: %s", b.scrubToken(err))
		b.sendMessage(ctx, msg.Chat.ID, "⚠️ Файл из этого сообщения прочитать не удалось. Перешли его мне ещё раз или пришли заново.")
		return
	}
	if !b.offerCopy(ctx, msg.Chat.ID, file) {
		b.sendMessage(ctx, msg.Chat.ID, "⚠️ В этом файле нет копии настроек.")
	}
}

// documentOf finds out what file a message has. Telegram does not say that along with
// a tap when the message is older than two days, but it does when the message is
// forwarded.
func (b *TelegramBot) documentOf(ctx context.Context, chatID int64, msgID int) (*tgDocument, error) {
	data, err := b.apiPost(ctx, "forwardMessage", map[string]any{
		"chat_id": chatID, "from_chat_id": chatID, "message_id": msgID, "disable_notification": true})
	if err != nil {
		return nil, err
	}
	var out struct {
		Result tgMessage `json:"result"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decoding forwardMessage response: %w", err)
	}
	b.deleteMessage(ctx, chatID, out.Result.MessageID)
	if out.Result.Document == nil {
		return nil, errors.New("forwardMessage: no document")
	}
	return out.Result.Document, nil
}

// offerCopy asks whether to restore the settings from file. It returns false if that is
// no copy of any.
func (b *TelegramBot) offerCopy(ctx context.Context, chatID int64, file []byte) bool {
	text, ask, err := b.Settings.Plan(ctx, file)
	switch {
	case errors.Is(err, ErrNotACopy):
		return false
	case err != nil:
		b.sendMessage(ctx, chatID, "⚠️ Эта копия настроек не подходит: "+err.Error())
	case !ask:
		b.sendMessage(ctx, chatID, text)
	default:
		offer := b.newOffer(chatID, file, text)
		b.sendMessageKB(ctx, chatID, text, offer.kb())
	}
	return true
}

// newOffer puts a file into the place of the one that the chat was asked about before.
func (b *TelegramBot) newOffer(chatID int64, file []byte, text string) *copyOffer {
	offer := &copyOffer{id: newScanToken(), file: file, text: text}
	b.copyMu.Lock()
	defer b.copyMu.Unlock()
	if b.copyOffers == nil {
		b.copyOffers = map[int64]*copyOffer{}
	}
	b.copyOffers[chatID] = offer
	return offer
}

// takeOffer returns the offer that a button is about, for the caller alone, or nil if
// it is gone. busy says that somebody else is at it: the button was tapped twice.
func (b *TelegramBot) takeOffer(chatID int64, id string) (offer *copyOffer, busy bool) {
	b.copyMu.Lock()
	defer b.copyMu.Unlock()
	offer = b.copyOffers[chatID]
	switch {
	case offer == nil || offer.id != id:
		return nil, false
	case offer.running:
		return nil, true
	}
	offer.running = true
	return offer, false
}

// dropOffer forgets an offer, unless there is a new one by now.
func (b *TelegramBot) dropOffer(chatID int64, offer *copyOffer) {
	b.copyMu.Lock()
	defer b.copyMu.Unlock()
	if offer != nil && b.copyOffers[chatID] == offer {
		delete(b.copyOffers, chatID)
	}
}

func (o *copyOffer) kb() inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "♻️ Восстановить", CallbackData: "cpyyes:" + o.id}},
		{{Text: "↩️ Отмена", CallbackData: "cpyno:" + o.id}},
	}}
}

func (b *TelegramBot) restoreCopy(ctx context.Context, cb tgCallbackQuery, id string) {
	chatID := cb.Message.Chat.ID
	offer, busy := b.takeOffer(chatID, id)
	switch {
	case busy:
		return
	case offer == nil:
		b.editCB(ctx, cb, "Этой копии у меня уже нет: пришла другая, или сервер перезапускался. Пришли файл ещё раз.", backKB("menu"))
		return
	}
	defer b.dropOffer(chatID, offer)
	ctx = stay(ctx) // a second tap does not mean that the result is of no interest

	text, ask, err := b.Settings.Plan(ctx, offer.file)
	if err == nil && text != offer.text { // a router may have connected meanwhile
		kb := backKB("menu")
		if ask {
			kb = b.newOffer(chatID, offer.file, text).kb()
			text = "За это время кое-что изменилось, поэтому спрошу ещё раз.\n\n" + text
		}
		b.editCB(ctx, cb, text, kb)
		return
	}
	var then func()
	if err == nil {
		b.editCB(ctx, cb, "⏳ Восстанавливаю…", inlineKeyboard{})
		text, then, err = b.Settings.Restore(ctx, offer.file)
	}
	if err != nil {
		b.logger().Printf("telegram: restoring the settings: %v", err)
		b.editCB(ctx, cb, "⚠️ Не получилось: "+err.Error(), b.newOffer(chatID, offer.file, offer.text).kb())
		return
	}
	b.editCB(ctx, cb, text, backKB("menu"))
	if then != nil {
		then()
	}
}

const (
	rivalGap   = time.Minute     // without a conflict, and the next one is a new story
	rivalAfter = 2 * time.Minute // from when on it is no server that is just being restarted
	rivalEvery = 12 * time.Hour
)

// rival is another program that asks Telegram for the updates of the same bot.
type rival struct{ since, last, told time.Time }

// watchForRival warns of two servers with one bot, as it happens when the old one goes
// on after a move: each gets some of the taps, and answers from what it knows. err is
// what getUpdates has failed with.
func (b *TelegramBot) watchForRival(err error, now time.Time) {
	var answer *apiError
	if !errors.As(err, &answer) || answer.code != http.StatusConflict || !strings.Contains(answer.description, "other getUpdates") {
		return
	}
	r := &b.rival
	if now.Sub(r.last) > rivalGap {
		r.since = now
	}
	r.last = now
	if now.Sub(r.since) < rivalAfter || now.Sub(r.told) < rivalEvery {
		return
	}
	r.told = now
	who, _ := os.Hostname()
	if ip := detectOutboundIP(); ip != "" {
		who += " (" + ip + ")"
	}
	b.NotifyServer("⚠️ Этого бота обслуживают сразу два сервера, и команды с кнопками попадают то на один, то на другой.\n\n" +
		"Это сообщение от сервера " + who + ", версия " + bareVersion(b.CurrentVersion) + ". Оставь один из двух, а на другом выполни:\n" + StopServer)
}
