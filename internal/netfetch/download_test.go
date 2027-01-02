package netfetch

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// over makes the chain's three steps ordinary clients that tell the server which
// one is asking, and shortens the limits.
func over(t *testing.T, handler func(way string, w http.ResponseWriter, r *http.Request)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(r.Header.Get("X-Way"), w, r)
	}))
	t.Cleanup(srv.Close)
	d, s, v, ts, lf, wl, sl := direct, smallHello, viaProxy, TunnelProxy, Logf, wayLimit, stallLimit
	t.Cleanup(func() {
		direct, smallHello, viaProxy, TunnelProxy, Logf, wayLimit, stallLimit = d, s, v, ts, lf, wl, sl
	})
	direct, smallHello = named("direct"), named("small")
	viaProxy = func(*url.URL) http.RoundTripper { return named("tunnel") }
	TunnelProxy = func() *url.URL { return &url.URL{Scheme: "socks5h", Host: "127.0.0.1:1080"} }
	Logf = nil
	stallLimit = 150 * time.Millisecond
	return srv.URL + "/file"
}

type named string

func (n named) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Way", string(n))
	return http.DefaultTransport.RoundTrip(r)
}

func TestSave_GivesUpAWayThatDoesNotDeliver(t *testing.T) {
	// a body that is announced and never comes to its end
	hang := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, strings.Repeat("x", 600))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
	cases := map[string]struct {
		direct, small func(http.ResponseWriter, *http.Request)
		want          string
	}{
		"stalls half-way": {direct: hang, want: "via small"},
		"both stall":      {direct: hang, small: hang, want: "via tunnel"},
		"an error page":   {direct: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "rate limit", http.StatusForbidden) }, want: "via small"},
		"cut short": {direct: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			_, _ = io.WriteString(w, "half")
		}, want: "via small"},
		"nothing is wrong": {want: "via direct"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			url := over(t, func(way string, w http.ResponseWriter, r *http.Request) {
				switch {
				case way == "direct" && tc.direct != nil:
					tc.direct(w, r)
				case way == "small" && tc.small != nil:
					tc.small(w, r)
				default:
					_, _ = io.WriteString(w, "via "+way)
				}
			})
			dest := filepath.Join(t.TempDir(), "f")
			if err := Save(context.Background(), url, dest, 1<<20); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(dest); string(got) != tc.want {
				t.Errorf("got %q, want %q and nothing of the way before", got, tc.want)
			}
			if got, err := Get(context.Background(), url, 1<<20); err != nil || string(got) != tc.want {
				t.Errorf("Get = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// A slow download is not a stalled one, however long it takes.
func TestSave_SlowIsNotStalled(t *testing.T) {
	var ways atomic.Int32
	url := over(t, func(way string, w http.ResponseWriter, _ *http.Request) {
		ways.Add(1)
		for range 8 {
			_, _ = io.WriteString(w, "x")
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
		}
	})
	got, err := Get(context.Background(), url, 100)
	if err != nil || string(got) != "xxxxxxxx" || ways.Load() != 1 {
		t.Errorf("got %q, %v over %d ways; want all of it over the first", got, err, ways.Load())
	}
}

func TestSave_LeavesNothingBehind(t *testing.T) {
	url := over(t, func(_ string, w http.ResponseWriter, _ *http.Request) { http.Error(w, "no such file", 404) })
	dest := filepath.Join(t.TempDir(), "f")
	err := Save(context.Background(), url, dest, 1<<20)
	if err == nil || !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "через туннель") {
		t.Errorf("err = %v, want what every way answered", err)
	}
	if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
		t.Error("a file was left behind")
	}

	url = over(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 101))
	})
	if _, err := Get(context.Background(), url, 100); err == nil {
		t.Error("a body over the limit was taken")
	}
	if b, err := Get(context.Background(), url, 101); err != nil || len(b) != 101 {
		t.Errorf("Get = %d bytes, %v; want the 101 the limit allows", len(b), err)
	}
}

func TestSave_TheCallerGaveUp(t *testing.T) {
	var ways atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	url := over(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
		ways.Add(1)
		cancel()
		http.Error(w, "too late", 500)
	})
	if err := Save(ctx, url, filepath.Join(t.TempDir(), "f"), 100); err == nil || ways.Load() != 1 {
		t.Errorf("err = %v after %d ways, want an error after one", err, ways.Load())
	}
}
