package mcpadmin

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime/debug"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
	"golang.org/x/net/netutil"
)

func wanted(d mcpstate.Dir) (mcpstate.Settings, bool) {
	c, e := d.Load()
	if e == nil && c.Enabled {
		return c, true
	}
	_, e = os.Stat(d.Path("pending"))
	return c, e == nil
}

// Supervise owns only the MCP child, never the forwarding processes.
func Supervise(ctx context.Context, config string) {
	supervise(ctx, config, 3*time.Second, func(ctx context.Context) {
		if exe, e := os.Executable(); e == nil {
			child := exec.CommandContext(ctx, exe, "internal", "mcp-serve")
			isolate(child)
			_ = child.Run()
		}
	})
}

func supervise(ctx context.Context, config string, interval time.Duration, start func(context.Context)) {
	d := mcpstate.For(config)
	for ctx.Err() == nil {
		if _, ok := wanted(d); ok {
			start(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// Serve runs in the child process. Even a disabled listener must finish
// outstanding recovery, without exposing a network endpoint.
func Serve(ctx context.Context, config string) error {
	debug.SetMemoryLimit(24 << 20)
	dir := mcpstate.For(config)
	c, ok := wanted(dir)
	if !ok {
		return nil
	}
	s := &server{dir: dir, settings: c, config: config, run: run}
	done := make(chan error, 1)
	if c.Enabled {
		l, e := net.Listen("tcp4", c.Addr())
		if e == nil {
			srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 50 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
			defer srv.Close()
			go func() { done <- srv.Serve(netutil.LimitListener(l, 8)) }()
		} else {
			// A port conflict must not prevent a pending rollback.
			if _, err := os.Stat(dir.Path("pending")); err != nil {
				return errors.New("MCP listen failed")
			}
			c.Enabled = false
		}
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := s.recoverExpired(ctx); err != nil {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(30 * time.Second):
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-tick.C:
		}
		now, ok := wanted(dir)
		if !ok || now.Port != c.Port || now.Enabled != c.Enabled || now.Restart != c.Restart {
			return nil
		}
	}
}
