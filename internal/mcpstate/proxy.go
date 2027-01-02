package mcpstate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// All commands are built from validated DNS labels and port numbers.
// No router configuration or command output is echoed to the bot.
func ndmc(ctx context.Context, line string) (string, error) {
	out, err := exec.CommandContext(ctx, "ndmc", "-c", line).Output()
	if err != nil {
		return "", errors.New("команда KeeneticOS отклонена")
	}
	return string(out), nil
}

type execute func(context.Context, string) (string, error)

func (s Settings) Probe(ctx context.Context) error {
	cli := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+s.Addr()+"/mcp", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-KX-Probe", "1")
	res, err := cli.Do(req)
	if err != nil {
		return errors.New("MCP ещё не слушает порт или порт занят")
	}
	res.Body.Close()
	if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != "Bearer" || res.Header.Get("X-KX-Worker") != "mcp" {
		return errors.New("порт не принадлежит MCP")
	}
	return nil
}

func (d Dir) publish(ctx context.Context, s Settings, on bool, run execute) (string, error) {
	if on == s.Published {
		return "", errors.New("публикация уже в этом состоянии")
	}
	if err := s.Validate(); err != nil {
		return "", err
	}
	if s.Host == "" {
		return "", errors.New("задайте полное имя поддомена")
	}
	label, _, _ := strings.Cut(s.Host, ".")
	if on {
		if !s.Enabled {
			return "", errors.New("сначала включите MCP")
		}
		if err := s.Probe(ctx); err != nil {
			return "", err
		}
	}
	rc, e := run(ctx, "show running-config")
	if e != nil || !strings.Contains(rc, "interface ") {
		return "", errors.New("не удалось проверить существующие публикации")
	}
	base := "ip http proxy " + label
	upstream := fmt.Sprintf("upstream http 127.0.0.1 %d", s.Port)
	exists, ours, inside := false, false, false
	for _, line := range strings.Split(rc, "\n") {
		trimmed := strings.TrimSpace(line)
		if line == trimmed {
			inside = trimmed == base
		}
		if inside || strings.HasPrefix(trimmed, base+" ") {
			exists = true
			if trimmed == upstream || trimmed == base+" "+upstream {
				ours = true
			}
		}
	}
	if on && exists || !on && exists && !ours {
		return "", errors.New("публикация занята или изменена вручную, проверьте настройки Keenetic")
	}
	if on {
		// Reject partial setup. Only expose after TLS redirect and preserved
		// request metadata have been configured.
		for _, sub := range []string{"", upstream, "domain ndns", "ssl redirect", "x-real-ip", "preserve-host", "preserve-origin", "timeout 60", "security-level public"} {
			if _, err := run(ctx, strings.TrimSpace(base+" "+sub)); err != nil {
				if sub != "" {
					_, _ = run(ctx, "no "+base)
				}
				return "", errors.New("KeeneticOS не приняла настройки HTTPS, проверьте публикации")
			}
		}
	} else if exists {
		if _, e := run(ctx, "no "+base); e != nil {
			return "", errors.New("не удалось снять публикацию")
		}
	}
	if _, err := run(ctx, "system configuration save"); err != nil {
		if on {
			_, _ = run(ctx, "no "+base)
		}
		return "", errors.New("не удалось сохранить конфигурацию Keenetic")
	}
	s.Published = on
	if err := d.Save("settings.json", s); err != nil {
		if on {
			_, _ = run(ctx, "no "+base)
			_, _ = run(ctx, "system configuration save")
		}
		return "", err
	}
	if on {
		return "Настроена публикация " + s.URL() + ". Проверьте подключение.", nil
	}
	return "Публикация снята", nil
}
