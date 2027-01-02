package mcpadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/keenetic"
)

const maxChunk = 48 << 10

type output struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Code      int    `json:"exitCode"`
	Truncated bool   `json:"truncated"`
}
type limited struct {
	buf   bytes.Buffer
	full  bool
	limit int
}

func (b *limited) Write(p []byte) (int, error) {
	n := len(p)
	capacity := b.limit
	if capacity == 0 {
		capacity = maxChunk
	}
	if n > capacity-b.buf.Len() {
		p = p[:capacity-b.buf.Len()]
		b.full = true
	}
	b.buf.Write(p)
	return n, nil
}

type runner func(context.Context, string, []string, string) (output, error)

func run(ctx context.Context, name string, args []string, input string) (output, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.WaitDelay = time.Second
	isolate(cmd)
	var out, errout limited
	if name == "ndmc" && len(args) == 2 && args[1] == "show running-config" {
		out.limit = maxFile
	}
	cmd.Stdout = &out
	cmd.Stderr = &errout
	err := cmd.Run()
	if ctx.Err() != nil {
		return output{}, errors.New("command deadline exceeded")
	}
	if err != nil && cmd.ProcessState == nil {
		return output{}, errors.New("could not start command")
	}
	return output{out.buf.String(), errout.buf.String(), cmd.ProcessState.ExitCode(), out.full || errout.full}, nil
}

var localClient = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (s *server) rci(ctx context.Context, body json.RawMessage) (any, error) {
	cfg, err := config.Load(s.config)
	if err != nil {
		return nil, errors.New("router config unavailable")
	}
	base, err := url.Parse(cfg.RCI.BaseURL())
	if err != nil || base.Hostname() != "127.0.0.1" || base.Scheme != "http" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.Path != "" {
		return nil, errors.New("RCI must use local IPv4 loopback")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base.String()+"/rci/", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid RCI endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.RCI.Token != "" {
		req.Header.Set(keenetic.RCITokenHeader, cfg.RCI.Token)
	}
	resp, err := localClient.Do(req)
	if err != nil {
		return nil, errors.New("RCI unavailable")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2*maxChunk+1))
	if resp.StatusCode != 200 || err != nil || len(b) > 2*maxChunk || !json.Valid(b) {
		return nil, errors.New("RCI rejected request or returned invalid or oversized JSON")
	}
	return json.RawMessage(b), nil
}
