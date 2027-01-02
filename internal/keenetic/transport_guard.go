package keenetic

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Use one running-config snapshot for ownership and dependencies. A failed
// read must never look like an empty set of routes. Don't echo router config
// (it may include credentials) in errors sent to Telegram.
func transportConfig(ctx context.Context) (string, error) {
	rc, err := ndmcRun(ctx, "show running-config")
	if err != nil || (!strings.HasPrefix(rc, "interface ") && !strings.Contains(rc, "\ninterface ")) {
		return "", fmt.Errorf("не удалось проверить настройки Keenetic. Отключение отменено")
	}
	return rc, nil
}

func checkLists(iface string, lists []DesiredRoute) error {
	for _, l := range lists {
		if !l.Disabled && l.Iface == iface {
			return fmt.Errorf("%s используется списком «%s». Сначала смените интерфейс списка или отключите его в «Маршруты»", iface, strings.TrimPrefix(l.Group, RouteGroupPrefix))
		}
	}
	return nil
}

// Look beyond this application's object-groups. A manual DNS route, a
// static route, a policy or the default internet connection also needs
// the interface, even while the link has no traffic.
func checkRouting(rc, iface string) error {
	block := ""
	for line := range strings.SplitSeq(rc, "\n") {
		body := strings.TrimLeft(line, " \t")
		f := strings.Fields(body)
		if len(f) == 0 {
			continue
		}
		if line == body {
			block = strings.TrimSpace(line)
		}
		if f[0] == "no" || f[0] == "description" || f[0] == "!" {
			continue
		}
		if block == "interface "+iface && len(f) >= 2 && f[0] == "ip" && f[1] == "global" {
			return fmt.Errorf("%s используется для выхода в интернет. Сначала измените приоритеты подключений Keenetic", iface)
		}
		if f[0] == "dns-proxy" || f[0] == "ip" || f[0] == "ipv6" {
			f = f[1:]
		}
		if len(f) < 2 {
			continue
		}
		kind := ""
		switch f[0] {
		case "route":
			kind = "маршруте"
			if f[1] == "object-group" {
				if len(f) < 4 || unquote(f[3]) != iface {
					continue
				}
				return fmt.Errorf("%s используется в DNS-маршруте «%s». Сначала переключите или отключите маршрут", iface, unquote(f[2]))
			}
		case "permit", "policy", "priority", "multipath":
			kind = "политике подключений"
		default:
			continue
		}
		for _, token := range f[1:] {
			if unquote(token) == iface {
				return fmt.Errorf("%s используется в %s Keenetic. Сначала выберите другой интерфейс", iface, kind)
			}
		}
	}
	return nil
}

// CheckProxyPortUnused includes manually configured ProxyN interfaces. A
// remote upstream using the same port number is unrelated to our listener.
func CheckProxyPortUnused(ctx context.Context, port int, lanIP string, lists []DesiredRoute) error {
	rc, err := transportConfig(ctx)
	if err != nil {
		return err
	}
	local := map[string]bool{"localhost": true, lanIP: true}
	for line := range strings.SplitSeq(rc, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "ip" && f[1] == "address" {
			local[stripMask(f[2])] = true
		}
	}
	addrs, addrErr := net.InterfaceAddrs()
	for _, addr := range addrs {
		local[stripMask(addr.String())] = true
	}
	proxies, _ := parseIfaces(rc, "Proxy", "")
	for iface := range proxies {
		body, _ := ifaceBlock(rc, iface)
		down, match := false, false
		for _, line := range body {
			down = down || line == "down"
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "proxy" || f[1] != "upstream" {
				continue
			}
			if len(f) < 4 {
				return fmt.Errorf("не удалось проверить upstream %s", iface)
			}
			upstream, err := strconv.Atoi(f[3])
			if err != nil {
				return fmt.Errorf("не удалось проверить порт %s", iface)
			}
			ip := net.ParseIP(f[2])
			if upstream == port && (addrErr != nil || ip == nil || ip.IsLoopback() || local[f[2]]) {
				match = true
			}
		}
		if !match {
			continue
		}
		if err := checkLists(iface, lists); err != nil {
			return err
		}
		if err := checkRouting(rc, iface); err != nil {
			return err
		}
		if !down {
			return fmt.Errorf("%s использует локальный порт %d. Сначала переключите этот Proxy на другой вход", iface, port)
		}
	}
	return nil
}

// CheckInterfaceUnused guards explicit Proxy and TUN shutdowns before the
// caller changes config or releases the TUN device.
func CheckInterfaceUnused(ctx context.Context, iface string, lists []DesiredRoute) error {
	if iface == "" {
		return fmt.Errorf("не удалось определить интерфейс. Отключение отменено")
	}
	if err := checkLists(iface, lists); err != nil {
		return err
	}
	rc, err := transportConfig(ctx)
	if err != nil {
		return err
	}
	if tunIfaceNameOK(iface) {
		used, ours := parseIfaces(rc, "OpkgTun", TunIfaceMarker)
		if ours != "" && ours != iface || ours == "" && used[iface] {
			return fmt.Errorf("не удалось подтвердить, что %s принадлежит keenetic-xray. Отключение отменено", iface)
		}
	}
	return checkRouting(rc, iface)
}

// A failed save or a restored config can leave a marked interface on
// the router even when the transport is disabled. In that case callers
// pass an empty configured name. Only a live marker authorizes removal.
func unusedManagedInterface(ctx context.Context, prefix, marker, configured string, lists []DesiredRoute) (string, error) {
	rc, err := transportConfig(ctx)
	if err != nil {
		return "", err
	}
	used, ours := parseIfaces(rc, prefix, marker)
	if configured != "" && (ours != "" && configured != ours || used[configured] && ours == "") {
		return "", fmt.Errorf("не удалось подтвердить, что %s принадлежит keenetic-xray. Отключение отменено", configured)
	}
	iface := ours
	if iface == "" {
		iface = configured
	}
	if iface == "" {
		return "", nil
	}
	if !strings.HasPrefix(iface, prefix) || !(wgIfaceNameOK(iface) || tunIfaceNameOK(iface)) {
		return "", fmt.Errorf("неверное имя интерфейса %s", prefix)
	}
	if err := checkLists(iface, lists); err != nil {
		return "", err
	}
	if err := checkRouting(rc, iface); err != nil {
		return "", err
	}
	return ours, nil
}

// ClearUnusedWGTransport removes only the interface inspected above.
func ClearUnusedWGTransport(ctx context.Context, configured string, lists []DesiredRoute) (string, error) {
	iface, err := unusedManagedInterface(ctx, "Wireguard", WGIfaceMarker, configured, lists)
	if err != nil || iface == "" {
		return "", err
	}
	return iface, removeWGInterface(ctx, iface)
}

// ClearUnusedTunTransport rechecks the marker and routes after the wait
// for Xray. A held device is not an orphan, even if the config says off.
func ClearUnusedTunTransport(ctx context.Context, configured string, lists []DesiredRoute) (string, error) {
	iface, err := unusedManagedInterface(ctx, "OpkgTun", TunIfaceMarker, configured, lists)
	if err != nil || iface == "" {
		return "", err
	}
	link, err := TunLinkState(ctx, iface)
	if err != nil || link.Link == "" {
		return "", fmt.Errorf("не удалось проверить состояние %s. Интерфейс сохранён", iface)
	}
	if link.CarrierUp() {
		return "", fmt.Errorf("%s ещё используется. Повторите отключение после остановки входа TUN", iface)
	}
	return iface, removeTunInterface(ctx, iface)
}
