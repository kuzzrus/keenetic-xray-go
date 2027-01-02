package mcpstate

import (
	"strings"
	"testing"
)

func TestSettings(t *testing.T) {
	d := Dir(t.TempDir())
	s, err := d.Load()
	if err != nil || s.Enabled || s.Digest != "" {
		t.Fatal("unsafe default")
	}
	for _, args := range [][]string{{"on"}, {"port", "22"}, {"allow"}, {"allow", "10.0.0.1/8"}, {"https", "user@router.test"}, {"token", "raw"}} {
		if _, e := d.Control(t.Context(), args); e == nil {
			t.Fatal(args)
		}
	}
	token := Token()
	for _, args := range [][]string{{"token", Hash(token)}, {"port", "19888"}, {"allow", "192.0.2.0/24", "2001:db8::1"}, {"https", "router.test"}, {"on"}} {
		out, e := d.Control(t.Context(), args)
		if e != nil || strings.Contains(out, Hash(token)) {
			t.Fatal(e)
		}
	}
	s, err = d.Load()
	if err != nil || !s.Enabled || s.URL() != "https://router.test/mcp" || s.Port != 19888 {
		t.Fatal("cold load")
	}
	if _, err = d.Control(t.Context(), []string{"revoke"}); err != nil {
		t.Fatal(err)
	}
	s, err = d.Load()
	if err != nil || s.Enabled || s.Digest != "" {
		t.Fatal("still active")
	}
}
