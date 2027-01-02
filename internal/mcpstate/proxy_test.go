package mcpstate

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNativePublication(t *testing.T) {
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-KX-Worker", "mcp")
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(401)
	}))
	defer worker.Close()
	for _, tc := range []string{"success", "conflict", "error"} {
		t.Run(tc, func(t *testing.T) {
			d := Dir(t.TempDir())
			s := Settings{Enabled: true, Host: "mcp.home.keenetic.pro", Port: worker.Listener.Addr().(*net.TCPAddr).Port, Digest: Hash(Token()), Allow: []string{"203.0.113.8"}}
			var commands []string
			nd := func(_ context.Context, line string) (string, error) {
				commands = append(commands, line)
				if tc == "error" && strings.HasSuffix(line, "preserve-host") {
					return "", errors.New("failure")
				}
				rc := "interface Bridge0\n"
				if tc == "conflict" {
					rc += "ip http proxy mcp\n    upstream http 192.168.1.1 80\n"
				}
				return rc, nil
			}
			_, e := d.publish(t.Context(), s, true, nd)
			if (e == nil) != (tc == "success") {
				t.Fatal(e)
			}
			if tc == "conflict" && len(commands) != 1 {
				t.Fatal("replaced existing proxy")
			}
			if tc == "error" && commands[len(commands)-1] != "no ip http proxy mcp" {
				t.Fatal("partial publication")
			}
			if tc == "success" {
				for _, part := range []string{"upstream http 127.0.0.1", "domain ndns", "ssl redirect", "x-real-ip", "preserve-origin", "preserve-host", "system configuration save"} {
					if !strings.Contains(strings.Join(commands, "\n"), part) {
						t.Fatal(part)
					}
				}
				got, e := d.Load()
				if e != nil || !got.Published {
					t.Fatal("lost publication")
				}
			}
		})
	}
}
