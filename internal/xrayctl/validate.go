package xrayctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ConfigRejection is Xray's explicit configuration error (main/run.go).
// A timeout, a signal or a failure to start or write the test file says
// nothing about whether this core understands the config.
type ConfigRejection struct{ Err error }

func (e *ConfigRejection) Error() string { return e.Err.Error() }
func (e *ConfigRejection) Unwrap() error { return e.Err }

// ValidateConfig runs `<binary> run -test -c <configPath>`: xray builds the
// whole instance from the config -- every inbound and outbound handler --
// and exits without starting it, so no port is bound and no device is
// touched. It is how a config naming something this xray-core does not know
// (the `tun` inbound on a core from before it existed) is caught before the
// production process is restarted into a crash loop. On failure the error
// carries the tail of what xray printed. env is added to the child's
// environment, like Supervisor.Env.
func ValidateConfig(ctx context.Context, binary, configPath string, env []string) error {
	cmd := exec.CommandContext(ctx, binary, "run", "-test", "-c", configPath)
	if env != nil {
		cmd.Env = append(append([]string{}, os.Environ()...), env...)
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("xray -test: %w", ctx.Err())
	}
	reason := fmt.Errorf("xray -test: %w: %s", err, tailLines(string(out), 3))
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 23 {
		return &ConfigRejection{Err: reason}
	}
	return reason
}

// ValidateConfigData is ValidateConfig for a config that is not on disk: it is
// written to a private temp file for the check and removed afterwards.
func ValidateConfigData(ctx context.Context, binary string, data []byte, env []string) error {
	f, err := os.CreateTemp("", "keenetic-xray-check-*.json") // 0600: it can hold keys
	if err != nil {
		return fmt.Errorf("temp file for the xray check: %w", err)
	}
	defer os.Remove(f.Name())
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("temp file for the xray check: %w", werr)
	}
	return ValidateConfig(ctx, binary, f.Name(), env)
}

// tailLines is the last n non-empty lines of s, joined with " | ".
func tailLines(s string, n int) string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
