// Command keenetic-xray-control-server is the VPS-side counterpart to
// keenetic-xray's `agent` subcommand: it queues commands for polling
// router agents and exposes them through a Telegram bot. It is not part
// of the router installer, shares no deployment with it, and never runs
// on a router.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/botcontrol"
	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
	"github.com/kuzzrus/keenetic-xray-go/internal/version"
	"golang.org/x/crypto/acme/autocert"
)

// telegramAPI and githubAPI are for the tests, which have those of their own.
var telegramAPI, githubAPI string

func main() {
	err := run(os.Args[1:])
	if errors.Is(err, errRestart) {
		err = startOver()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "keenetic-xray-control-server:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && (args[0] == "version" || args[0] == "-version" || args[0] == "--version") {
		fmt.Println(version.String())
		return nil
	}

	configPath := envOr("KEENETIC_XRAY_CS_CONFIG", defaultConfigPath)

	if len(args) >= 1 && args[0] == "setup" {
		return cmdSetup(configPath, args[1:])
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, configPath)
}

// serve is the server itself. It runs until ctx is done, and returns errRestart if it
// is to be started again.
func serve(ctx context.Context, configPath string) error {
	cfg, err := loadSettings(configPath)
	if err != nil {
		return err
	}

	cert, err := botcontrol.LoadOrGenerateCert(cfg.CertPath, cfg.KeyPath, "keenetic-xray-control-server")
	if err != nil {
		return fmt.Errorf("loading/generating TLS certificate: %w", err)
	}
	fingerprint, err := botcontrol.FingerprintSHA256(cert)
	if err != nil {
		return fmt.Errorf("computing certificate fingerprint: %w", err)
	}

	// tlsConfig serves the self-signed cert generated/loaded above by
	// default; with a domain configured, ACME-issued certs join it via
	// SNI so already-pinned agents and newly-migrated domain agents are
	// both served correctly off the same listener (see dualCertGetter).
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	var acmeMgr *autocert.Manager
	if cfg.Domain != "" {
		acmeMgr = newAutocertManager(cfg.Domain, cfg.AutocertCacheDir)
		tlsConfig = &tls.Config{GetCertificate: dualCertGetter(cert, cfg.Domain, acmeMgr)}
	}

	store, err := botcontrol.LoadStore(cfg.QueuePath)
	if err != nil {
		return fmt.Errorf("loading queue store: %w", err)
	}

	// Carry any routers pinned in config.json into the runtime registry --
	// the very first time this store file is ever used, never again
	// after that (BOT-03: re-seeding on every startup made a router
	// removed via the bot's /remove_router come right back as long as
	// config.json still listed it). After this the registry -- mutable
	// from the bot with /add_router and /remove_router -- is the sole
	// source of truth for which routers may authenticate.
	if err := store.SeedRoutersFromConfig(cfg.Routers); err != nil {
		return fmt.Errorf("seeding routers from config: %w", err)
	}

	logger := log.New(os.Stderr, "", log.LstdFlags)

	// Let's Encrypt's HTTP-01 check always dials :80, whatever
	// cfg.ListenAddr is -- but only while we are asking it for a
	// certificate, so the port is bound just then (see acmeGate), not for
	// the life of the process.
	if acmeMgr != nil {
		gate := attachACMEGate(acmeMgr, ":80", logger.Printf)
		defer gate.Close()
	}

	allowedChats := make(map[int64]bool, len(cfg.AllowedChatIDs))
	for _, id := range cfg.AllowedChatIDs {
		allowedChats[id] = true
	}
	bot := &botcontrol.TelegramBot{
		MCPOwnerID:   cfg.MCPOwnerID,
		Token:        cfg.TelegramToken,
		AllowedChats: allowedChats,
		Store:        store,
		Fingerprint:  fingerprint,
		Domain:       cfg.Domain,
		ServerURL:    cfg.PublicURL,
		ListenAddr:   cfg.ListenAddr,
		Logger:       logger,
		APIBase:      telegramAPI,
		// The systemd .path unit installed by server-install.sh watches
		// this file; touching it kicks off the root self-update.
		SelfUpdatePath: filepath.Join(filepath.Dir(cfg.QueuePath), "update.request"),
		CurrentVersion: version.Version,
		UpdateChecker:  &updatecheck.Checker{BaseURL: githubAPI},
	}
	notePath := filepath.Join(filepath.Dir(cfg.QueuePath), "restored.txt")
	restart := make(chan struct{})
	bot.Settings = &mover{configPath: configPath, cfg: cfg, store: store, notePath: notePath,
		restart: sync.OnceFunc(func() { close(restart) })}
	if note := takeNote(notePath); note != "" {
		bot.NotifyServer(note)
	}

	if err := store.Restored(); err != nil {
		logger.Println("queue store:", err)
		bot.NotifyServer(fmt.Sprintf("⚠️ Файл с роутерами и очередью команд не прочитался, роутеры взяты из запасной копии. "+
			"Команды, которые ждали в очереди, потеряны.\n\n%v", err))
	}

	// Best-effort: announce a just-completed self-update (see
	// notifyIfUpdated) -- never fatal to starting up.
	versionFile := filepath.Join(filepath.Dir(cfg.QueuePath), "last_version.txt")
	updated, err := notifyIfUpdated(versionFile, func(text string) {
		if len(store.Routers()) == 0 {
			text += "\n\nРоутеров пока нет, добавить их можно в /menu. Если это переезд со старого сервера, пришли сюда файл с копией его настроек."
		}
		bot.NotifyServer(text)
	})
	if err != nil {
		logger.Println("version-change check failed:", err)
	}

	// The agent pushes failover/daemon-start events to /agent/event; the
	// bot fans them out to the allowed chats.
	server := botcontrol.NewServer(botcontrol.ServerConfig{
		Store:       store,
		Auth:        store,
		Fingerprint: fingerprint,
		Logger:      logger,
		OnEvent:     bot.NotifyEvent,
	})

	told := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	go func() { errCh <- botcontrol.ListenAndServeTLSDynamic(ctx, cfg.ListenAddr, tlsConfig, server) }()
	go func() { errCh <- bot.Run(ctx) }()
	go store.KeepFlushed(ctx, time.Minute, logger.Printf)
	go (&botcontrol.OfflineWatcher{Store: store, Notify: bot.NotifyOffline}).Run(ctx)
	go func() {
		// The agents come after the server: the bot asks first, and the watcher
		// does not name the same routers again.
		(&botcontrol.AppUpdateWatcher{
			Store:          store,
			Checker:        bot.UpdateChecker,
			CurrentVersion: version.Version,
			Notify:         bot.NotifyAppUpdate,
			Announced:      bot.ServerStarted(updated),
		}).Run(ctx)
	}()

	if acmeMgr != nil {
		go (&certWatch{domain: cfg.Domain, cache: acmeMgr.Cache, notify: bot.NotifyServer, logf: logger.Printf}).run(ctx)
		logger.Printf("listening on %s (domain %s, ACME cert + fingerprint %s fallback, %d router(s) registered; :80 opens only while the certificate is being issued or renewed)",
			cfg.ListenAddr, cfg.Domain, fingerprint, len(store.Routers()))
	} else {
		logger.Printf("listening on %s (fingerprint %s, %d router(s) registered)", cfg.ListenAddr, fingerprint, len(store.Routers()))
	}

	running, result := 2, error(nil)
	select {
	case <-restart:
		result = errRestart
	case err := <-errCh:
		running--
		if ctx.Err() == nil { // nobody has asked it to stop
			result = err
		}
	}
	logger.Println("shutting down...")
	cancel()
	for ; running > 0; running-- {
		<-errCh // the listener and the bot have to be through before the store is written
	}
	if err := store.Flush(); err != nil {
		logger.Println("saving the queue store:", err)
	}
	if result == errRestart && told.Err() != nil {
		return nil // whoever has told it to stop meanwhile would wait for ever
	}
	return result
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
