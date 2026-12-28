package adaptiveroute

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// No test here is to reach the kernel of the machine it runs on.
func init() {
	ipsetAddQuick = func(string, string, time.Duration) error { return errors.New("not in a test") }
}

func TestAddIP_TheToolOnlyIfNeeded(t *testing.T) {
	ran := stubIPSet(t, "")
	quick := ipsetAddQuick
	t.Cleanup(func() { ipsetAddQuick = quick })

	var got []any
	ipsetAddQuick = func(set, ip string, ttl time.Duration) error {
		got = []any{set, ip, ttl}
		return nil
	}
	if err := AddIP(context.Background(), "s", "198.51.100.7", time.Minute); err != nil {
		t.Fatal(err)
	}
	if want := []any{"s", "198.51.100.7", time.Minute}; !reflect.DeepEqual(got, want) || len(*ran) != 0 {
		t.Errorf("asked the kernel for %v and ran %v, want %v and nothing", got, *ran, want)
	}

	ipsetAddQuick = quick
	if err := AddIP(context.Background(), "s", "198.51.100.7", time.Minute); err != nil {
		t.Fatal(err)
	}
	if want := []string{"add s 198.51.100.7 -exist timeout 60"}; !reflect.DeepEqual(*ran, want) {
		t.Errorf("ran %q, want %q", *ran, want)
	}
}
