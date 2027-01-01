package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
	"github.com/kuzzrus/keenetic-xray-go/internal/netfetch"
	"github.com/kuzzrus/keenetic-xray-go/internal/selfupdate"
)

// The router's own tunnel -- the production xray's local SOCKS inbound --
// is internal/netfetch's last way out for this binary's downloads:
// xray-core, naive and susanin updates, presets, the RU range list,
// subscriptions, the rollback .ipk. The port is read from the config on
// every use, since a bot action can change it; on a first install no
// xray runs yet, and that step just fails fast. cmdDaemon points Logf at
// daemon.log; the CLI prints to stderr.
func init() {
	netfetch.TunnelSOCKS = tunnelSOCKS
	netfetch.Logf = func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

// cmdFetch is `curl -fsSL <url> [-o <file>]` for a router without curl. The bot's
// update button and install.sh turn to it there, and by hand it makes an update:
// keenetic-xray internal fetch <address of install.sh> | sh
func cmdFetch(args []string) error {
	var url, dest string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-o" && i+1 < len(args):
			i++
			dest = args[i]
		case url == "" && (strings.HasPrefix(a, "https://") || strings.HasPrefix(a, "http://")):
			url = a
		default:
			return fmt.Errorf("usage: keenetic-xray internal fetch <url> [-o <file>]")
		}
	}
	if url == "" {
		return fmt.Errorf("usage: keenetic-xray internal fetch <url> [-o <file>]")
	}
	if dest != "" {
		return netfetch.Save(context.Background(), url, dest, 64<<20)
	}
	b, err := netfetch.Get(context.Background(), url, 4<<20)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}

// cmdSHA256 is `sha256sum <file>` for a router without one: install.sh checks
// the package it has downloaded against the release's checksums.txt, and on an
// update this program is there to count for it.
func cmdSHA256(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: keenetic-xray internal sha256 <file>")
	}
	sum, err := selfupdate.FileSHA256(args[0])
	if err != nil {
		return err
	}
	fmt.Println(sum)
	return nil
}

func tunnelSOCKS() string {
	cfg, err := config.Load(configPath())
	if err != nil || cfg.Failover.SOCKSPort <= 0 {
		return ""
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Failover.SOCKSPort))
}
