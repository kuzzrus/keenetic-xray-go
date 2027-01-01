package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

func cmdAgent(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: keenetic-xray agent {configure|enable|disable|status} [args]")
	}
	switch args[0] {
	case "configure":
		return agentConfigure(args[1:])
	case "enable":
		return agentSetEnabled(true)
	case "disable":
		return agentSetEnabled(false)
	case "status":
		return agentStatus()
	default:
		return fmt.Errorf("unknown agent subcommand %q", args[0])
	}
}

func agentConfigure(args []string) error {
	var serverURL, routerID, fingerprint, token string
	switch len(args) {
	case 3:
		// No pinned fingerprint: serverURL must resolve to a domain
		// serving a CA-issued certificate (the control server's
		// ACME/autocert support) -- trust goes through the ordinary
		// chain instead of a hardcoded leaf hash.
		serverURL, routerID, token = args[0], args[1], args[2]
	case 4:
		serverURL, routerID, fingerprint, token = args[0], args[1], args[2], args[3]
	default:
		return fmt.Errorf("usage: keenetic-xray agent configure <control-server-url> <router-id> [fingerprint-sha256] <token>")
	}

	if err := botcontrol.CheckControlServerURL(serverURL); err != nil {
		return err
	}

	// One `agent configure` at a time, from reading the settings to the last
	// of the two files: two that took turns at them could leave the address of
	// one server next to the token of another, each having put back what it
	// took for the token before.
	//
	// The lock goes by the settings file, whose directory this command needs
	// whatever else it does (Save makes it where there is none, and so does
	// this). Without the lock it does not go on: nothing else keeps two apart.
	lock := configPath() + ".agent"
	if err := os.MkdirAll(filepath.Dir(lock), 0o755); err != nil {
		return err
	}
	unlock, err := config.LockPath(lock)
	if err != nil {
		return fmt.Errorf("the lock of `agent configure` (%s.lock) was not to be had -- another one is at work, or the file cannot be made: %w", lock, err)
	}
	defer unlock()

	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}

	tokenFile := cfg.Agent.TokenFile
	if tokenFile == "" {
		tokenFile = defaultAgentTokenPath()
	}
	// And by the token file. Two configures with a settings file each
	// (KEENETIC_XRAY_CONFIG) may share that one, and this is what keeps the
	// first from putting its old token back over the second's new one. Always
	// after the lock above, so that no two wait for each other; and under the
	// same name after the file's, so that the two locks are one only where the
	// settings and the token are one file.
	tokenLock := tokenFile + ".agent"
	unlockToken, err := config.LockPath(tokenLock)
	if err != nil {
		return fmt.Errorf("the lock of `agent configure` (%s.lock) was not to be had -- another one is at work, or the file cannot be made: %w", tokenLock, err)
	}
	defer unlockToken()
	// Token lives in its own 0600 file, never in config.json -- doctor
	// and any future config dumps must never be able to leak it.
	//
	// That makes two files for one change. The token there was is kept until
	// the settings that go with the new one are saved: see putTokenBack.
	oldToken, oldTokenErr := os.ReadFile(tokenFile)
	if oldTokenErr != nil && !errors.Is(oldTokenErr, fs.ErrNotExist) {
		// There is a token and it cannot be read: then it could not be put
		// back either. Nothing is written over it.
		return fmt.Errorf("reading the token file %s that is there now: %w", tokenFile, oldTokenErr)
	}
	if err := atomicfile.Write(tokenFile, []byte(strings.TrimSpace(token)+"\n"), 0o600); err != nil {
		return fmt.Errorf("writing token file %s: %w", tokenFile, err)
	}

	cfg.Agent.ControlServerURL = serverURL
	cfg.Agent.RouterID = routerID
	cfg.Agent.FingerprintSHA256 = fingerprint
	cfg.Agent.TokenFile = tokenFile

	if err := cfg.Save(configPath()); err != nil {
		if backErr := putTokenBack(tokenFile, oldToken, oldTokenErr); backErr != nil {
			return fmt.Errorf("%w; and the token in %s is the new one already: %v", err, tokenFile, backErr)
		}
		return err
	}
	fmt.Println("agent configured; run `keenetic-xray agent enable` to turn it on")
	return nil
}

// putTokenBack undoes agentConfigure's write of the token file when the
// settings were not saved after it: another command changed config.json
// meanwhile, or the config does not validate. Left as it was, the router had
// the new server's token next to the old server's address, and an agent that
// neither server would take -- with nothing to say so until it was restarted.
// old and oldErr are what reading the file gave before it was written.
func putTokenBack(tokenFile string, old []byte, oldErr error) error {
	switch {
	case oldErr == nil:
		return atomicfile.Write(tokenFile, old, 0o600)
	case errors.Is(oldErr, fs.ErrNotExist):
		return os.Remove(tokenFile)
	default:
		return fmt.Errorf("what was there before could not be read: %w", oldErr)
	}
}

func agentSetEnabled(enabled bool) error {
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	if enabled {
		// FingerprintSHA256 is deliberately not required here: empty
		// means CA-trust mode (a domain with an ACME-issued cert), not
		// "not configured" -- see agentConfigure and AgentOptions.validate.
		if cfg.Agent.ControlServerURL == "" || cfg.Agent.RouterID == "" || cfg.Agent.TokenFile == "" {
			return fmt.Errorf("agent is not configured -- run `keenetic-xray agent configure` first")
		}
		// A config.json written before the address was checked, or by hand.
		if err := botcontrol.CheckControlServerURL(cfg.Agent.ControlServerURL); err != nil {
			return err
		}
	}
	cfg.Agent.Enabled = enabled
	if err := cfg.Save(configPath()); err != nil {
		return err
	}
	fmt.Printf("agent enabled: %v\n", enabled)
	return nil
}

func agentStatus() error {
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	fmt.Printf("enabled: %v\n", cfg.Agent.Enabled)
	fmt.Printf("control server: %s\n", orNotSet(cfg.Agent.ControlServerURL))
	fmt.Printf("router id: %s\n", orNotSet(cfg.Agent.RouterID))
	fmt.Printf("fingerprint: %s\n", orNotSet(cfg.Agent.FingerprintSHA256))
	if cfg.Agent.TokenFile == "" {
		fmt.Println("token file: not set")
	} else if _, err := os.Stat(cfg.Agent.TokenFile); err == nil {
		fmt.Printf("token file: %s (present)\n", cfg.Agent.TokenFile)
	} else {
		fmt.Printf("token file: %s (MISSING)\n", cfg.Agent.TokenFile)
	}
	return nil
}

func orNotSet(s string) string {
	if s == "" {
		return "(not set)"
	}
	return s
}

// loadAgentOptions builds botcontrol.AgentOptions from cfg, reading the
// token from its own file rather than config.json.
func loadAgentOptions(cfg *config.Config) (botcontrol.AgentOptions, error) {
	if err := botcontrol.CheckControlServerURL(cfg.Agent.ControlServerURL); err != nil {
		return botcontrol.AgentOptions{}, err
	}
	tokenBytes, err := os.ReadFile(cfg.Agent.TokenFile)
	if err != nil {
		return botcontrol.AgentOptions{}, fmt.Errorf("reading agent token file %s: %w", cfg.Agent.TokenFile, err)
	}
	return botcontrol.AgentOptions{
		ControlServerURL:  cfg.Agent.ControlServerURL,
		RouterID:          cfg.Agent.RouterID,
		Token:             strings.TrimSpace(string(tokenBytes)),
		FingerprintSHA256: cfg.Agent.FingerprintSHA256,
	}, nil
}
