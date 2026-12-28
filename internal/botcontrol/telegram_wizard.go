package botcontrol

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// wizState is a per-chat multi-step text dialog: /add_router (id, then
// display name), /rename (one step), and the 🔗 Источники flow (paste a
// link or subscription URL for one slot). It exists so a menu button can
// prompt for input the same way a text command's arguments would.
type wizState struct {
	step     wizStep
	routerID string
	primary  bool   // wizSlotSource: which slot the pasted source feeds
	listName string // wizRoute*: the target route list
	del      bool   // wizRouteEntries: remove rather than add
	addonID  string // wizAddonConfig: the component being configured
	// secretDeleted is whether the message holding a secret (wizRCIToken)
	// was deleted from the chat -- see handleMessage.
	secretDeleted bool
}

type wizStep int

const (
	wizRouterID wizStep = iota
	wizRouterName
	wizRenameName
	wizSlotSource
	wizPorts
	wizProxyIface
	wizRouteName    // route list: step 1, the name (new-list flow)
	wizRouteEntries // route list: the domains/subnets to add or remove
	wizRouteIface   // an interface name for an already-chosen list
	wizDNSCustom    // custom DoT/DoH upstream lines for 🧭 DNS
	wizAddonConfig  // key=value tweaks for a 🧩 Дополнения component
	wizRCIToken     // the RCI access token for 🔌 RCI -- a secret, deleted from the chat on receipt
)

// wizardStepIs reports whether chatID's active dialog is at step.
func (b *TelegramBot) wizardStepIs(chatID int64, step wizStep) bool {
	b.wizardMu.Lock()
	defer b.wizardMu.Unlock()
	st, ok := b.wizards[chatID]
	return ok && st.step == step
}

// markSecretDeleted records on chatID's dialog whether the message that
// carried its secret was deleted.
func (b *TelegramBot) markSecretDeleted(chatID int64, deleted bool) {
	b.wizardMu.Lock()
	defer b.wizardMu.Unlock()
	if st, ok := b.wizards[chatID]; ok {
		st.secretDeleted = deleted
	}
}

func (b *TelegramBot) startAddRouterWizard(ctx context.Context, chatID int64) {
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizRouterID}
	b.wizardMu.Unlock()
	b.sendMessage(ctx, chatID, "Добавление роутера.\n\nВведите id (латиница, цифры, _ или -), например home.\nОтмена: /cancel")
}

func (b *TelegramBot) startRenameWizard(ctx context.Context, chatID int64, routerID string) {
	if !b.Store.HasRouter(routerID) {
		b.sendMessage(ctx, chatID, fmt.Sprintf("нет такого роутера %q. Список: /routers", routerID))
		return
	}
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizRenameName, routerID: routerID}
	b.wizardMu.Unlock()
	b.sendMessage(ctx, chatID, "Новое имя для "+routerID+" («-» — как id).\nОтмена: /cancel")
}

// startSlotSourceWizard prompts for one slot's source -- a vless://,
// naive+https://, or vpn:// (AmneziaWG) link, or an http(s):// subscription
// URL, optionally followed by a selector (index or a name substring) for
// a multi-profile subscription. Applied via set_primary_source /
// set_backup_source, which merge the resolved profile, repoint the slot
// and rebind xray.
func (b *TelegramBot) startSlotSourceWizard(ctx context.Context, chatID int64, routerID string, primary bool) {
	if !b.Store.HasRouter(routerID) {
		b.sendMessage(ctx, chatID, fmt.Sprintf("нет такого роутера %q. Список: /routers", routerID))
		return
	}
	slot := "резервной"
	if primary {
		slot = "основной"
	}
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizSlotSource, routerID: routerID, primary: primary}
	b.wizardMu.Unlock()
	b.sendMessage(ctx, chatID,
		"Источник для "+slot+" ("+routerID+"):\nвставь vless://, naive+https:// или vpn:// ссылку, пришли .conf-файл (AmneziaWG), либо http(s):// URL подписки.\n"+
			"Для подписки можно добавить селектор через пробел — номер профиля или часть названия.\nОтмена: /cancel")
}

// startPortsWizard prompts for new SOCKS/HTTP inbound port numbers.
// Unlike the CLI wizard, the control server has no direct view of the
// router's current config (a separate process, possibly a separate
// machine entirely) to show as defaults -- /status <router> or the
// card's own 📊 Статус ("xray: слушает :N") has that. Applied via
// set_ports, which validates both, saves, rebinds xray, and (if Proxy0
// is on) re-points its upstream to match.
func (b *TelegramBot) startPortsWizard(ctx context.Context, chatID int64, routerID string) {
	if !b.Store.HasRouter(routerID) {
		b.sendMessage(ctx, chatID, fmt.Sprintf("нет такого роутера %q. Список: /routers", routerID))
		return
	}
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizPorts, routerID: routerID}
	b.wizardMu.Unlock()
	b.sendMessage(ctx, chatID,
		"Смена портов ("+routerID+").\nПришли два новых номера через пробел: SOCKS HTTP (например: 1080 1081).\n"+
			"Текущие видно в 📊 Статус.\nОтмена: /cancel")
}

// startProxyIfaceWizard prompts for the Keenetic Proxy interface name
// the daemon should drive (Proxy0, Proxy1, ...). Like the ports wizard it
// doesn't echo the current value -- the control server has no direct view
// of the router's config; 📊 Показать on the same screen has it. Applied
// via proxy0_config with an empty protocol slot (interface only).
func (b *TelegramBot) startProxyIfaceWizard(ctx context.Context, chatID int64, routerID string) {
	if !b.Store.HasRouter(routerID) {
		b.sendMessage(ctx, chatID, fmt.Sprintf("нет такого роутера %q. Список: /routers", routerID))
		return
	}
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizProxyIface, routerID: routerID}
	b.wizardMu.Unlock()
	b.sendMessage(ctx, chatID,
		"Интерфейс Keenetic для ("+routerID+").\nПришли имя: Proxy0, Proxy1, Proxy2 …\n"+
			"Proxy0 — по умолчанию. Отмена: /cancel")
}

// startRCITokenWizard prompts for the RCI access token KeeneticOS 5.2+
// requires. The reply is a secret: handleMessage deletes it from the chat
// before this dialog even reads it.
func (b *TelegramBot) startRCITokenWizard(ctx context.Context, chatID int64, routerID string) {
	if !b.Store.HasRouter(routerID) {
		b.sendMessage(ctx, chatID, fmt.Sprintf("нет такого роутера %q. Список: /routers", routerID))
		return
	}
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizRCIToken, routerID: routerID}
	b.wizardMu.Unlock()
	b.sendMessage(ctx, chatID,
		"Токен RCI для "+routerID+".\nСоздай его: "+rciTokenHowTo+", скопируй и пришли сюда одним сообщением.\n"+
			"Сообщение с токеном я сразу удалю из чата.\nОтмена: /cancel")
}

func (b *TelegramBot) wizardRCIToken(ctx context.Context, chatID int64, st *wizState, line string) {
	token := strings.TrimSpace(line)
	if !config.ValidRCIToken(token) {
		b.sendMessage(ctx, chatID, "это не похоже на токен: одна строка из латиницы, цифр и +/=_.- от 16 символов. Ещё раз или /cancel") // stays armed
		return
	}
	b.wizardClear(chatID, st)
	out, answered, errText := b.enqueueAndWait(ctx, st.routerID, ActionRCIToken, []string{token})
	reply := b.stepResult(answered, errText, strings.TrimSpace(out))
	if !st.secretDeleted {
		reply += "\n\n⚠️ Удалить сообщение с токеном не получилось — удали его сам: токен даёт права администратора на роутере."
	}
	b.sendMessage(ctx, chatID, reply)
}

// wizardClear ends dialog st, unless a button has started another one meanwhile.
func (b *TelegramBot) wizardClear(chatID int64, st *wizState) {
	b.wizardMu.Lock()
	if b.wizards[chatID] == st {
		delete(b.wizards, chatID)
	}
	b.wizardMu.Unlock()
}

// handleWizardText feeds one message line into a chat's active dialog.
// It returns true if the message was consumed by a dialog (so the normal
// command dispatch should be skipped). Any /command other than /cancel
// aborts the dialog and is left for dispatch to handle.
func (b *TelegramBot) handleWizardText(ctx context.Context, chatID int64, text string) bool {
	b.wizardMu.Lock()
	st, ok := b.wizards[chatID]
	b.wizardMu.Unlock()
	if !ok {
		return false
	}

	if strings.HasPrefix(text, "/") && (st.step != wizRCIToken || isCommandLine(text)) {
		b.wizardClear(chatID, st)
		if text == "/cancel" {
			b.sendMessage(ctx, chatID, "Отменено.")
			return true
		}
		return false // let dispatch run the command
	}

	switch st.step {
	case wizRouterID:
		if !ValidRouterID(text) {
			b.sendMessage(ctx, chatID, "id: латиница, цифры, _ или -, до 32 символов. Ещё раз или /cancel")
			return true
		}
		if b.Store.HasRouter(text) {
			b.sendMessage(ctx, chatID, fmt.Sprintf("роутер %q уже есть. Другой id или /cancel", text))
			return true
		}
		st.routerID = text
		st.step = wizRouterName
		b.sendMessage(ctx, chatID, "Имя для отображения (например: Дом). «-» — как id.")
		return true

	case wizRouterName:
		name := strings.TrimSpace(text)
		if name == "" || name == "-" {
			name = st.routerID
		}
		token, err := b.Store.AddRouter(st.routerID, name)
		b.wizardClear(chatID, st)
		if err != nil {
			b.sendMessage(ctx, chatID, fmt.Sprintf("не добавлено: %v", err))
			return true
		}
		b.sendConfigureHint(ctx, chatID, st.routerID, token)
		return true

	case wizRenameName:
		name := strings.TrimSpace(text)
		if name == "" || name == "-" {
			name = st.routerID
		}
		err := b.Store.RenameRouter(st.routerID, name)
		b.wizardClear(chatID, st)
		if err != nil {
			b.sendMessage(ctx, chatID, fmt.Sprintf("не переименовано: %v", err))
			return true
		}
		b.sendMessage(ctx, chatID, "✅ теперь: "+name)
		return true

	case wizSlotSource:
		b.wizardSetSlotSource(ctx, chatID, st, strings.TrimSpace(text))
		return true

	case wizPorts:
		b.wizardSetPorts(ctx, chatID, st, strings.TrimSpace(text))
		return true

	case wizProxyIface:
		b.wizardSetProxyIface(ctx, chatID, st, strings.TrimSpace(text))
		return true

	case wizRCIToken:
		b.wizardRCIToken(ctx, chatID, st, text)
		return true

	case wizRouteName:
		name := strings.TrimSpace(text)
		if !config.ValidRouteListName(name) {
			b.sendMessage(ctx, chatID, "имя: 1..32 символа, минимум одна латинская буква/цифра (оно станет именем object-group на роутере). Ещё раз или /cancel")
			return true
		}
		st.listName = name
		st.step = wizRouteEntries
		verb := "добавить в"
		if st.del {
			verb = "убрать из"
		}
		b.sendMessage(ctx, chatID, "Что "+verb+" список \""+name+"\":\nвставь домены, IP и подсети — через пробел, запятую или с новой строки.\nОтмена: /cancel")
		return true

	case wizRouteEntries:
		b.wizardRouteEntries(ctx, chatID, st, text)
		return true

	case wizRouteIface:
		b.wizardRouteIface(ctx, chatID, st, strings.TrimSpace(text))
		return true

	case wizDNSCustom:
		b.wizardDNSCustom(ctx, chatID, st, text)
		return true

	case wizAddonConfig:
		b.wizardAddonConfig(ctx, chatID, st, text)
		return true
	}

	b.wizardClear(chatID, st)
	return true
}

// maxConfFile is far more than any WireGuard configuration has.
const maxConfFile = 64 << 10

// handleWizardDocument feeds one uploaded file into a chat's active
// dialog when that dialog is waiting for a slot source (wizSlotSource,
// started by startSlotSourceWizard) -- lets a user send an AmneziaWG
// .conf as a file instead of pasting a vpn:// link. Returns false when
// there's no dialog wanting a document right now, so the caller can
// reply with a generic hint instead of silently dropping the file.
func (b *TelegramBot) handleWizardDocument(ctx context.Context, chatID int64, doc *tgDocument) bool {
	b.wizardMu.Lock()
	st, ok := b.wizards[chatID]
	b.wizardMu.Unlock()
	if !ok || st.step != wizSlotSource {
		return false
	}

	data, err := b.downloadFile(ctx, doc.FileID)
	if err != nil {
		b.sendMessage(ctx, chatID, fmt.Sprintf("не удалось скачать файл %q: %s", doc.FileName, b.scrubToken(err)))
		return true // consumed -- wizard stays armed, same as a bad pasted link
	}

	if len(data) > maxConfFile {
		b.sendMessage(ctx, chatID, "это не похоже на .conf AmneziaWG: файл слишком большой. Ещё раз или /cancel")
		return true
	}

	// A vpn:// link is exactly "vpn://" + base64(.conf text) -- see
	// ParseAmneziaWGURI's own doc comment -- so a .conf file's raw bytes
	// reduce to that same shape and can go through wizardSetSlotSource
	// unchanged, no separate parsing path to keep in sync.
	src := "vpn://" + base64.RawStdEncoding.EncodeToString(data)
	b.wizardSetSlotSource(ctx, chatID, st, src)
	return true
}

func (b *TelegramBot) wizardSetSlotSource(ctx context.Context, chatID int64, st *wizState, line string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		b.sendMessage(ctx, chatID, "нужна vless://, naive+https:// или vpn:// ссылка, либо http(s):// URL. Ещё раз или /cancel")
		return
	}
	src := fields[0]
	// vless:// / naive+ / vpn:// are direct share links (ParseProfileURI's
	// own scheme set -- see its doc comment); http(s):// here means a
	// subscription URL instead (internal/subscription), a case
	// ParseProfileURI doesn't and shouldn't handle, so this can't just
	// delegate the whole check to it.
	isSource := strings.HasPrefix(src, "vless://") || strings.HasPrefix(src, "naive+") ||
		strings.HasPrefix(src, "vpn://") ||
		strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://")
	if !isSource {
		b.sendMessage(ctx, chatID, "нужна vless://, naive+https:// или vpn:// ссылка, либо http(s):// URL. Ещё раз или /cancel") // stays armed
		return
	}
	args := []string{src}
	if len(fields) > 1 {
		args = append(args, strings.Join(fields[1:], " "))
	}

	b.wizardClear(chatID, st)
	action := ActionSetBackupSource
	if st.primary {
		action = ActionSetPrimarySource
	}
	out, answered, errText := b.enqueueAndWait(ctx, st.routerID, action, args)
	b.sendMessage(ctx, chatID, b.stepResult(answered, errText, "✅ "+strings.TrimSpace(out)))
}

func (b *TelegramBot) wizardSetPorts(ctx context.Context, chatID int64, st *wizState, line string) {
	fields := strings.Fields(line)
	if len(fields) != 2 {
		b.sendMessage(ctx, chatID, "нужно два числа через пробел: SOCKS HTTP. Ещё раз или /cancel") // stays armed
		return
	}

	b.wizardClear(chatID, st)
	out, answered, errText := b.enqueueAndWait(ctx, st.routerID, ActionSetPorts, fields)
	b.sendMessage(ctx, chatID, b.stepResult(answered, errText, "✅ "+strings.TrimSpace(out)))
}

func (b *TelegramBot) wizardSetProxyIface(ctx context.Context, chatID int64, st *wizState, line string) {
	iface := strings.Fields(line)
	if len(iface) != 1 || !config.ValidProxyIface(iface[0]) {
		b.sendMessage(ctx, chatID, "нужно одно имя вида Proxy0 / Proxy1. Ещё раз или /cancel") // stays armed
		return
	}

	b.wizardClear(chatID, st)
	out, answered, errText := b.enqueueAndWait(ctx, st.routerID, ActionProxy0Config, []string{"", iface[0]})
	b.sendMessage(ctx, chatID, b.stepResult(answered, errText, "✅ "+strings.TrimSpace(out)))
}

// startRouteEntriesWizard begins the two-step "add/remove entries in a
// route list" flow: step 1 asks for the list name (created if new, for
// add), step 2 takes the pasted domains/subnets.
func (b *TelegramBot) startRouteEntriesWizard(ctx context.Context, chatID int64, routerID string, del bool) {
	if !b.Store.HasRouter(routerID) {
		b.sendMessage(ctx, chatID, fmt.Sprintf("нет такого роутера %q. Список: /routers", routerID))
		return
	}
	b.wizardMu.Lock()
	b.wizards[chatID] = &wizState{step: wizRouteName, routerID: routerID, del: del}
	b.wizardMu.Unlock()
	verb := "Добавление в список"
	if del {
		verb = "Удаление из списка"
	}
	b.sendMessage(ctx, chatID, verb+" ("+routerID+").\nНазвание списка (латиница/цифры/-, напр. youtube):\nОтмена: /cancel")
}

func (b *TelegramBot) wizardRouteEntries(ctx context.Context, chatID int64, st *wizState, raw string) {
	entries := splitRouteEntries(raw)
	if len(entries) == 0 {
		b.sendMessage(ctx, chatID, "пусто — вставь домены/IP/подсети, или /cancel") // stays armed
		return
	}
	b.wizardClear(chatID, st)
	action := ActionRoutesAdd
	if st.del {
		action = ActionRoutesDel
	}
	out, answered, errText := b.enqueueAndWait(ctx, st.routerID, action, []string{st.listName, strings.Join(entries, " ")})
	msg := b.stepResult(answered, errText, "✅ "+strings.TrimSpace(out))
	if !st.del && answered && errText == "" {
		// Added: offer to find the other domains the new sites' pages load from.
		b.offerScan(ctx, chatID, st.routerID, st.listName, entries, msg)
		return
	}
	b.sendMessage(ctx, chatID, msg)
}

// stepResult phrases the outcome of one enqueueAndWait wizard step.
func (b *TelegramBot) stepResult(answered bool, errText, ok string) string {
	switch {
	case !answered:
		return errText
	case errText != "":
		return "ошибка: " + errText
	default:
		return ok
	}
}
