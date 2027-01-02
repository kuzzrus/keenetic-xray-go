package botcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
)

const ActionMCP = "mcp_admin_v1"

func (b *TelegramBot) mcpOwner(c tgChat, f tgSender) bool {
	if c.Type != "private" || c.ID <= 0 || f.ID != c.ID || !b.AllowedChats[c.ID] {
		return false
	}
	if b.MCPOwnerID != 0 {
		return b.MCPOwnerID == c.ID
	}
	for id, on := range b.AllowedChats {
		if on && id > 0 && id != c.ID {
			return false
		}
	}
	return true
}
func mcpMenu(id string) inlineKeyboard {
	btn := func(text, op string) inlineButton {
		return inlineButton{Text: text, CallbackData: "mcp:" + op + ":" + id}
	}
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{btn("Статус", "status"), btn("Тест подключения", "test")},
		{btn("Включить", "enable"), btn("Выключить", "off")},
		{btn("Перезапустить только MCP", "restart")},
		{btn("Порт", "port"), btn("IP/CIDR", "allow")},
		{btn("HTTPS · KeenDNS / CrazeDNS", "https"), btn("LAN HTTPS", "lan")},
		{btn("Опубликовать", "expose"), btn("Снять публикацию", "unpublish")},
		{btn("Создать / заменить токен", "generate"), btn("Отозвать", "revoke")},
		{btn("Подключить ИИ-агент", "connect")},
		{btn("Подтверждения", "approval"), {Text: "⬅️ Роутер", CallbackData: "router:" + id}},
	}}
}
func (b *TelegramBot) mcpCallback(ctx context.Context, cb tgCallbackQuery, op, id string) {
	if !ValidRouterID(id) || !b.Store.HasRouter(id) {
		return
	}
	kb := mcpMenu(id)
	prefix := "/mcp " + id + " "
	var text string
	switch op {
	case "menu":
		text = "🔐 MCP · " + id + "\nПолный доступ к роутеру. Задайте порт, IP клиентов, HTTPS и токен. Для запуска отдельно нажмите «Включить»."
	case "port":
		text = "Задайте локальный порт и измените upstream на прокси.\n" + prefix + "port 18787"
	case "allow":
		text = "Укажите IP клиентов через пробел. Пример\n" + prefix + "allow 192.0.2.7 2001:db8::/64"
	case "https":
		text = "Задайте свободный поддомен зарегистрированного имени KeenDNS/CrazeDNS. Разрешите IP клиента, включите MCP, затем нажмите «Опубликовать».\n" + prefix + "https mcp.home.keenetic.pro\nОтключить после снятия публикации\n" + prefix + "https off"
	case "lan":
		text = "Укажите адрес локального HTTPS-прокси на роутере и разрешите частный IP клиента. Настройка сертификата и прокси описана в docs/mcp.md.\n" + prefix + "lan router.home.arpa:8443\nОтключить\n" + prefix + "lan off"
	case "approval":
		text = "Нажмите «Статус». Сверьте ID и SHA-256 запроса, команду и откат с клиентом. Для одного повтора в течение трёх минут отправьте\n" + prefix + "approve <ID>"
	case "enable", "generate", "expose":
		action := "on"
		text = "Включить MCP с полными правами на этом роутере?"
		if op == "expose" {
			action = "publish"
			text = "Создать публичный HTTPS-прокси KeenDNS/CrazeDNS к MCP на роутере? Доступ ограничивают Bearer и IP/CIDR. Проверьте поддомен в статусе."
		}
		if op == "generate" {
			action = "rotate"
			text = "Создать токен? Старый токен перестанет работать."
		}
		kb = inlineKeyboard{InlineKeyboard: [][]inlineButton{{{Text: "Подтвердить", CallbackData: "mcp:" + action + ":" + id}, {Text: "Отмена", CallbackData: "mcp:menu:" + id}}}}
	case "status", "test", "off", "revoke", "rotate", "on", "connect", "publish", "unpublish", "restart":
		b.inBackground(cb.Message.Chat.ID, func() {
			out := b.mcpExecute(ctx, cb.Message.Chat.ID, id, []string{op})
			b.editCB(ctx, cb, out, kb)
		})
		return
	default:
		return
	}
	b.editCB(ctx, cb, text, kb)
}

func (b *TelegramBot) mcpCommand(ctx context.Context, chat int64, args []string) {
	if len(args) < 3 || !ValidRouterID(args[0]) || !b.Store.HasRouter(args[0]) {
		b.sendMessage(ctx, chat, "Откройте MCP в карточке роутера.")
		return
	}
	switch args[1] {
	case "allow", "https", "port", "approve", "lan":
	default:
		return
	}
	b.sendMessageKB(ctx, chat, b.mcpExecute(ctx, chat, args[0], args[1:]), mcpMenu(args[0]))
}

// No raw token in settings, command queues, results or registry exports.
// The connection URL comes from the owner's input, never an agent reply.
type mcpCredentials struct{ Token, Host, LAN string }

func (b *TelegramBot) mcpExecute(ctx context.Context, chat int64, id string, args []string) string {
	if !b.mcpMu.TryLock() {
		return "Выполняется другая операция MCP. Повторите позже."
	}
	defer b.mcpMu.Unlock()
	if !ValidRouterID(id) || !b.Store.HasRouter(id) || b.Store.path == "" {
		return "Роутер недоступен"
	}
	dir := mcpstate.Dir(filepath.Join(filepath.Dir(b.Store.path), "mcp-private"))
	registration, ok := b.Store.TokenFor(id)
	if !ok {
		return "Роутер недоступен"
	}
	file := mcpstate.Hash(id+"\x00"+registration) + ".json"
	var cred mcpCredentials
	if err := dir.Read(file, &cred); err != nil && !errors.Is(err, os.ErrNotExist) && args[0] != "revoke" {
		return "Не удалось прочитать параметры MCP"
	}
	op := args[0]
	if op == "connect" {
		if cred.Token == "" || !mcpstate.ValidHost(cred.Host) && !mcpstate.ValidLAN(cred.LAN) {
			return "Сначала настройте HTTPS и создайте токен."
		}
		args = []string{"verify", mcpstate.Hash(cred.Token), cred.Host, cred.LAN}
	}
	if !routerOnline(b.Store.LastPollAt(id)) {
		return "Роутер офлайн. Команда не поставлена в очередь."
	}
	switch op {
	case "rotate":
		cred.Token = mcpstate.Token()
		args = []string{"token", mcpstate.Hash(cred.Token)}
	case "lan":
		if len(args) != 2 {
			return "Укажите адрес HTTPS"
		}
		cred.LAN = strings.ToLower(args[1])
		if cred.LAN == "off" {
			cred.LAN = ""
		} else if !mcpstate.ValidLAN(cred.LAN) {
			return "Нужен локальный домен или частный IPv4"
		}
	case "https":
		if len(args) != 2 {
			return "Укажите одно доменное имя"
		}
		cred.Host = strings.ToLower(args[1])
		if cred.Host == "off" {
			cred.Host = ""
		} else if !mcpstate.ValidHost(cred.Host) {
			return "Укажите только доменное имя"
		}
	case "revoke":
		cred = mcpCredentials{}
	case "port", "approve":
		if len(args) != 2 {
			return "Нужен один аргумент"
		}
	case "test":
		if cred.Token != "" && cred.Host != "" {
			args = []string{"test", mcpstate.Hash(cred.Token), cred.Host, cred.LAN}
		}
	case "allow", "on", "off", "status", "publish", "unpublish", "connect", "restart":
	default:
		return "Неизвестная команда MCP"
	}
	cmd, err := b.enqueue(id, ActionMCP, args)
	if err != nil {
		return "Не удалось отправить команду"
	}
	res, ok := b.Store.AwaitResult(ctx, id, cmd.id, b.resultTimeout())
	if !ok {
		b.Store.Withdraw(id, cmd.id)
		return "Ответ не получен. Проверьте статус. Если меняли токен, повторите замену."
	}
	if res.Err != "" {
		if strings.Contains(res.Err, "unknown action") {
			return "Обновите агент роутера для управления MCP"
		}
		return "MCP · " + res.Err
	}
	switch op {
	case "connect":
		if res.Output != "verified" {
			return "Сначала проверьте настройки MCP на роутере."
		}
		return b.sendMCP(ctx, chat, cred)
	case "rotate", "revoke", "https", "lan":
		if dir.Save(file, cred) != nil {
			return "Роутер принял изменение, но сервер не сохранил параметры. Повторите операцию."
		}
	case "test":
		if cred.Host != "" && cred.Token != "" {
			return testMCP(ctx, cred)
		}
	}
	return res.Output
}

func testMCP(ctx context.Context, cred mcpCredentials) string {
	if !mcpstate.ValidHost(cred.Host) {
		return "Неверный домен"
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+cred.Host+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"keenetic-check","version":"1"}}}`))
	if err != nil {
		return "Неверный URL"
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cred.Token)
	resp, e := client.Do(req)
	if e != nil {
		return "Ошибка HTTPS. Проверьте домен и сертификат."
	}
	defer resp.Body.Close()
	var reply struct {
		Result struct{ ProtocolVersion string }
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&reply) != nil || reply.Result.ProtocolVersion == "" {
		return fmt.Sprintf("MCP не ответил на initialize (HTTP %d). Проверьте прокси и разрешение IP контрольного сервера.", resp.StatusCode)
	}
	return "HTTPS и Bearer работают. MCP " + reply.Result.ProtocolVersion
}

func clientText(host string) string {
	url := "https://" + host + "/mcp"
	name := "KEENETIC_MCP_TOKEN"
	claude := `{"type":"http","url":"` + url + `","headers":{"Authorization":"Bearer ${KEENETIC_MCP_TOKEN}"}}`
	return "Streamable HTTP\n" + htmlPre(url) + "\nAuthorization · Bearer\nСохраните токен в переменной окружения " + name + " через менеджер секретов. Команды для Bash.\n\nCodex\n" + htmlPre("codex mcp add keenetic --url "+url+" --bearer-token-env-var "+name) +
		"\nClaude Code\n" + htmlPre("claude mcp add-json keenetic '"+claude+"'") + "\n.mcp.json\n" + htmlPre(`{"mcpServers":{"keenetic":`+claude+"}}") +
		"\nVS Code · .vscode/mcp.json\n" + htmlPre(`{"servers":{"keenetic":{"type":"http","url":"`+url+`","headers":{"Authorization":"Bearer ${env:KEENETIC_MCP_TOKEN}"}}}}`)
}

func (b *TelegramBot) sendMCP(ctx context.Context, chat int64, c mcpCredentials) string {
	// Do not log errors or allow deferred answers to carry the token.
	var targets []string
	if mcpstate.ValidHost(c.Host) {
		targets = append(targets, clientText(c.Host))
	}
	if mcpstate.ValidLAN(c.LAN) {
		targets = append(targets, "LAN · "+clientText(c.LAN))
	}
	payload := map[string]any{"chat_id": chat, "text": strings.Join(targets, "\n\n") + "\n\nBearer-токен\n" + htmlPre(c.Token), "parse_mode": "HTML", "protect_content": true, "disable_web_page_preview": true}
	if _, err := b.apiPost(ctx, "sendMessage", payload); err != nil {
		return "Не удалось передать параметры в личный чат"
	}
	return "Параметры отправлены в личный чат. Удалите сообщение после подключения."
}
