package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

func TestCertWatch(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	cache := autocert.DirCache(t.TempDir())
	issue := func(left time.Duration) {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-day), NotAfter: now.Add(left)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer // as autocert's cachePut writes it
		_ = pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := cache.Put(context.Background(), "vps.example.com", buf.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	var said, logged []string
	w := &certWatch{domain: "vps.example.com", cache: cache,
		notify: func(s string) { said = append(said, s) },
		logf:   func(f string, _ ...any) { logged = append(logged, f) }}
	check := func(at time.Time, want string) {
		t.Helper()
		said = nil
		w.check(context.Background(), at)
		if want == "" && len(said) != 0 || want != "" && (len(said) != 1 || !strings.Contains(said[0], want)) {
			t.Errorf("said %q, want %q", said, want)
		}
	}
	check(now, "") // none yet
	issue(25 * day)
	check(now, "")
	issue(20*day + time.Hour)
	check(now, "через 20 дн.")
	check(now.Add(day), "")
	check(now.Add(3*day), "через 17 дн.")
	check(now.Add(30*day), "закончился")
	issue(120 * day)
	check(now.Add(40*day), "")
	if len(logged) != 0 {
		t.Errorf("logged %q", logged)
	}
	if err := cache.Put(context.Background(), "vps.example.com", []byte("rubbish")); err != nil {
		t.Fatal(err)
	}
	check(now, "")
	if len(logged) != 1 {
		t.Errorf("a broken file was not logged")
	}
}
