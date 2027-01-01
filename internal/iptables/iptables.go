// Package iptables runs the router's iptables with a bounded wait for
// xtables. ndm and the different features can all be updating it at once.
package iptables

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Run applies one change.
func Run(ctx context.Context, args ...string) error {
	_, err := Output(ctx, args...)
	return err
}

// Output keeps stderr out of the rule listing even on a noisy build.
func Output(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return invoke(ctx, args, func(argv []string) (string, int, error) {
		out, err := exec.CommandContext(ctx, "iptables", argv...).Output()
		if ctx.Err() != nil {
			return "", -1, ctx.Err()
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return "", exit.ExitCode(), fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return string(out), 0, err
	})
}

func invoke(ctx context.Context, args []string, run func([]string) (string, int, error)) (string, error) {
	argv := append([]string{"-w"}, args...)
	for attempt := 0; ; attempt++ {
		out, code, err := run(argv)
		if err == nil {
			return out, nil
		}
		// Old builds that reject -w have not executed the command.
		if code == 2 && attempt == 0 && (strings.Contains(err.Error(), "-w") || strings.Contains(err.Error(), "option -- 'w'")) {
			argv = args
			continue
		}
		// Retry only a reported lock conflict, never an ambiguous timeout.
		if code != 4 || attempt >= 3 || !strings.Contains(strings.ToLower(err.Error()), "lock") {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
