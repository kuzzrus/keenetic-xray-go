package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

const (
	certCheckEvery = 12 * time.Hour
	// certWarnBefore is well after autocert has begun to renew (30 days before the
	// end, then again every hour or so): by then it is not going to work by itself.
	certWarnBefore = 21 * 24 * time.Hour
	certWarnEvery  = 3 * 24 * time.Hour
)

// certWatch says in time that the domain's certificate is not being renewed.
// autocert tells nobody, and once it has run out the routers that dial the domain
// do not come back by themselves.
type certWatch struct {
	domain string
	cache  autocert.Cache
	notify func(string)
	logf   func(string, ...any)
	warned time.Time
}

func (w *certWatch) run(ctx context.Context) {
	ticker := time.NewTicker(certCheckEvery)
	defer ticker.Stop()
	for {
		w.check(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *certWatch) check(ctx context.Context, now time.Time) {
	end, err := cachedCertEnd(ctx, w.cache, w.domain)
	if err != nil {
		if !errors.Is(err, autocert.ErrCacheMiss) { // none has been issued yet
			w.logf("certificate check: %v", err)
		}
		return
	}
	left := end.Sub(now)
	if left > certWarnBefore || now.Sub(w.warned) < certWarnEvery {
		return
	}
	w.warned = now
	state := fmt.Sprintf("закончится через %d дн. (%s)", int(left.Hours()/24), end.Format("02.01.2006"))
	if left <= 0 {
		state = "закончился " + end.Format("02.01.2006")
	}
	w.notify(fmt.Sprintf("⚠️ Сертификат домена %s %s, а продлить его сервер пока не смог. Без него роутеры, которые подключены по домену, потеряют связь с ботом.\n\n"+
		"Проверь, что домен ведёт на этот сервер и что порт 80 открыт снаружи и не занят другой программой. "+
		"Причина в логе: journalctl -u keenetic-xray-control-server | grep -i acme", w.domain, state))
}

// cachedCertEnd is when the certificate that autocert keeps for domain runs out. It
// looks into the cache, where asking the manager would have one issued.
func cachedCertEnd(ctx context.Context, cache autocert.Cache, domain string) (time.Time, error) {
	data, err := cache.Get(ctx, domain)
	if err != nil {
		return time.Time{}, err
	}
	for { // the key, the certificate, the chain
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return time.Time{}, errors.New("no certificate in the cache")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return time.Time{}, err
		}
		return cert.NotAfter, nil
	}
}
