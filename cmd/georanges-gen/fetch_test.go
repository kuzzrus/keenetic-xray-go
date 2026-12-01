package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// quickBackoff keeps the retry tests from sleeping for the real 2 s and 6 s.
func quickBackoff(t *testing.T) {
	t.Helper()
	old := fetchBackoff
	fetchBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { fetchBackoff = old })
}

// server answers each request with the next entry of codes (the last one repeats);
// 200 serves body. It counts the requests.
func server(t *testing.T, body string, codes ...int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := int(hits.Add(1)) - 1
		code := codes[min(n, len(codes)-1)]
		if code != http.StatusOK {
			http.Error(w, "no", code)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestFetch_RetriesATransientFailure(t *testing.T) {
	quickBackoff(t)
	srv, hits := server(t, "payload", 503, 429, 200)
	got, err := fetch(srv.URL)
	if err != nil || string(got) != "payload" {
		t.Fatalf("fetch = %q, %v; want the payload after two retries", got, err)
	}
	if hits.Load() != 3 {
		t.Errorf("hits = %d, want 3", hits.Load())
	}
}

// A connection dropped mid-request is a transport error: tried again.
func TestFetch_RetriesADroppedConnection(t *testing.T) {
	quickBackoff(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			panic(http.ErrAbortHandler) // closes the connection without a response
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	if got, err := fetch(srv.URL); err != nil || string(got) != "ok" {
		t.Fatalf("fetch = %q, %v", got, err)
	}
}

func TestFetch_GivesUpAfterTheAttempts(t *testing.T) {
	quickBackoff(t)
	srv, hits := server(t, "", 500)
	if _, err := fetch(srv.URL); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("err = %v, want HTTP 500", err)
	}
	if hits.Load() != fetchAttempts {
		t.Errorf("hits = %d, want %d", hits.Load(), fetchAttempts)
	}
}

// A 404 will not get better by asking again.
func TestFetch_DoesNotRetryA404(t *testing.T) {
	quickBackoff(t)
	srv, hits := server(t, "", 404)
	if _, err := fetch(srv.URL); err == nil {
		t.Fatal("want an error")
	}
	if hits.Load() != 1 {
		t.Errorf("hits = %d, want 1", hits.Load())
	}
}

func TestFetchFirst_FallsBackToTheNextURL(t *testing.T) {
	quickBackoff(t)
	bad, badHits := server(t, "", 500)
	good, _ := server(t, "from the second", 200)
	got, used, err := fetchFirst([]string{bad.URL, good.URL})
	if err != nil || string(got) != "from the second" || used != good.URL {
		t.Fatalf("fetchFirst = %q from %s, %v", got, used, err)
	}
	if badHits.Load() != fetchAttempts {
		t.Errorf("the first URL was tried %d times, want %d before giving way", badHits.Load(), fetchAttempts)
	}

	_, _, err = fetchFirst([]string{bad.URL, bad.URL + "/x"})
	if err == nil || !strings.Contains(err.Error(), bad.URL) || !strings.Contains(err.Error(), bad.URL+"/x") {
		t.Errorf("when nothing answers the error should name every URL tried: %v", err)
	}
}

const ruDelegated = "2|ripencc|1|3|19700101|20261130|+0100\n" +
	"ripencc|RU|ipv4|5.8.0.0|8192|20120101|allocated\n" +
	"ripencc|RU|asn|12389|1|19990101|allocated\n" +
	"ripencc|DE|ipv4|9.9.9.0|256|20120101|allocated\n"

// fakeGet answers by the first URL of a registry: a body, or an error for "down".
func fakeGet(bodies map[string]string) func([]string) ([]byte, string, error) {
	return func(urls []string) ([]byte, string, error) {
		if b, ok := bodies[urls[0]]; ok {
			return []byte(b), urls[0], nil
		}
		return nil, "", errors.New("nothing answered")
	}
}

func TestHarvest_ReadsEveryRegistryAndPoolsTheirASNs(t *testing.T) {
	regs := []registry{
		{"A", []string{"a"}, true},
		{"B", []string{"b"}, false},
	}
	h, err := harvestRegistries(regs, fakeGet(map[string]string{
		"a": ruDelegated,
		"b": "2|x|1|2|19700101|20261130|+0000\nx|RU|ipv4|7.7.0.0|256|2012|allocated\nx|RU|asn|65000|1|2012|allocated\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.nets) != 2 || !h.ruASNs[12389] || !h.ruASNs[65000] || len(h.skipped) != 0 {
		t.Errorf("harvest = %d nets, ASNs %v, skipped %v", len(h.nets), h.ruASNs, h.skipped)
	}
}

// The case of 25-30 November: RIPE answered, AFRINIC's host stalled. The run
// goes on and says what it skipped.
func TestHarvest_AnOptionalRegistryNobodyAnswersForIsSkipped(t *testing.T) {
	regs := []registry{
		{"RIPE", []string{"ripe"}, true},
		{"AFRINIC", []string{"afrinic"}, false},
		{"LACNIC", []string{"lacnic"}, false},
	}
	h, err := harvestRegistries(regs, fakeGet(map[string]string{"ripe": ruDelegated, "lacnic": "2|lacnic|1|0|19700101|20261130|-0300\n"}))
	if err != nil {
		t.Fatalf("an optional registry being down must not fail the run: %v", err)
	}
	if len(h.skipped) != 1 || h.skipped[0] != "AFRINIC" || len(h.nets) != 1 {
		t.Errorf("harvest = %d nets, skipped %v", len(h.nets), h.skipped)
	}
}

func TestHarvest_ARequiredRegistryNobodyAnswersForFailsTheRun(t *testing.T) {
	regs := []registry{
		{"RIPE", []string{"ripe"}, true},
		{"APNIC", []string{"apnic"}, false},
	}
	_, err := harvestRegistries(regs, fakeGet(map[string]string{"apnic": ruDelegated}))
	if err == nil || !strings.Contains(err.Error(), "RIPE") {
		t.Errorf("err = %v, want the run to fail naming RIPE", err)
	}
}

// Every registry has a mirror first and its own host after it, and only RIPE
// NCC is required: the configuration the workflow actually runs.
func TestRegistries_Configuration(t *testing.T) {
	var required []string
	for _, r := range registries {
		if len(r.urls) < 2 {
			t.Errorf("%s has %d URLs, want a fallback", r.name, len(r.urls))
		}
		if r.required {
			required = append(required, r.name)
		}
		for _, u := range r.urls {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s: %q is not https", r.name, u)
			}
		}
	}
	if len(required) != 1 || required[0] != "RIPE NCC" {
		t.Errorf("required = %v, want only RIPE NCC", required)
	}
	for _, r := range registries[1:] {
		if !strings.HasPrefix(r.urls[0], ripeMirror) {
			t.Errorf("%s: first URL %q should be RIPE NCC's mirror", r.name, r.urls[0])
		}
	}
}

func cidrs(t *testing.T, ss ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, s := range ss {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func TestCheckDegraded(t *testing.T) {
	prev := cidrs(t, "10.0.0.0/16") // 65536 addresses

	// A tenth of a percent short: ordinary churn.
	if err := checkDegraded(prev, cidrs(t, "10.0.0.0/17", "10.0.128.0/18", "10.0.192.0/19", "10.0.224.0/20", "10.0.240.0/21", "10.0.248.0/22", "10.0.252.0/23", "10.0.254.0/24"), []string{"AFRINIC"}); err != nil {
		t.Errorf("a list 0.4%% smaller is ordinary churn: %v", err)
	}
	// 1.6% short: the skipped file might have held them.
	err := checkDegraded(prev, cidrs(t, "10.0.0.0/17", "10.0.128.0/18", "10.0.192.0/19", "10.0.224.0/20", "10.0.240.0/21", "10.0.248.0/22"), []string{"AFRINIC", "ARIN"})
	if err == nil || !strings.Contains(err.Error(), "AFRINIC, ARIN") {
		t.Errorf("err = %v, want a refusal naming the skipped registries", err)
	}
	// Bigger or equal: fine.
	if err := checkDegraded(prev, cidrs(t, "10.0.0.0/15"), []string{"AFRINIC"}); err != nil {
		t.Errorf("a bigger list: %v", err)
	}
	// Nothing committed yet (first run): nothing to compare with.
	if err := checkDegraded(nil, cidrs(t, "10.0.0.0/24"), []string{"AFRINIC"}); err != nil {
		t.Errorf("first run: %v", err)
	}
}

func TestReadCommitted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ru.txt")
	if err := os.WriteFile(path, []byte("# header\n\n10.0.0.0/24\n  10.0.1.0/24  \nnot a cidr\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readCommitted(path); len(got) != 2 || got[1].String() != "10.0.1.0/24" {
		t.Errorf("readCommitted = %v", got)
	}
	if got := readCommitted(filepath.Join(dir, "missing.txt")); got != nil {
		t.Errorf("a missing file: %v, want nil", got)
	}
}

func TestReportSkipped_WritesTheJobSummary(t *testing.T) {
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	reportSkipped(nil)
	if _, err := os.Stat(summary); err == nil {
		t.Error("nothing skipped: nothing should be written")
	}
	reportSkipped([]string{"AFRINIC"})
	b, _ := os.ReadFile(summary)
	if !strings.Contains(string(b), "AFRINIC") {
		t.Errorf("summary = %q", b)
	}
}

// A body cut short -- the length promised, the connection dropped -- is a read
// error, and worth another request.
func TestFetch_RetriesATruncatedBody(t *testing.T) {
	quickBackoff(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			fmt.Fprint(w, "only five")
			w.(http.Flusher).Flush() // the headers and the five bytes are out before the drop
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, "complete")
	}))
	defer srv.Close()
	if got, err := fetch(srv.URL); err != nil || string(got) != "complete" {
		t.Fatalf("fetch = %q, %v; want the complete body from the second request", got, err)
	}
}

func TestGuardDegraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ru.txt")
	if err := os.WriteFile(path, []byte("# header\n10.0.0.0/16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	half := cidrs(t, "10.0.0.0/17")

	// Registry skipped and the list lost half: refused.
	if err := guardDegraded(harvest{skipped: []string{"AFRINIC"}}, half, path); err == nil {
		t.Error("a degraded run that lost half the list was accepted")
	}
	// The same shrink in a run that read everything is whatever the registries say.
	if err := guardDegraded(harvest{}, half, path); err != nil {
		t.Errorf("a normal run is not subject to the guard: %v", err)
	}
	// Registry skipped, nothing lost: fine.
	if err := guardDegraded(harvest{skipped: []string{"AFRINIC"}}, cidrs(t, "10.0.0.0/16"), path); err != nil {
		t.Errorf("a degraded run that lost nothing: %v", err)
	}
}

// An error page served with a 200 is not a registry with nothing in it: it is
// skipped like any unusable file, so the shrink guard sees it.
func TestHarvest_AnOptionalFileThatIsNotDelegatedStatsIsSkipped(t *testing.T) {
	regs := []registry{
		{"RIPE", []string{"ripe"}, true},
		{"ARIN", []string{"arin"}, false},
	}
	h, err := harvestRegistries(regs, fakeGet(map[string]string{"ripe": ruDelegated, "arin": "<html>503 Service Unavailable</html>"}))
	if err != nil || len(h.skipped) != 1 || h.skipped[0] != "ARIN" {
		t.Fatalf("harvest = skipped %v, err %v", h.skipped, err)
	}
	if _, err := harvestRegistries(regs[:1], fakeGet(map[string]string{"ripe": "<html>oops</html>"})); err == nil {
		t.Error("a required registry served as an error page must fail the run")
	}
}

func TestFetchFirst_NoURLIsAnError(t *testing.T) {
	if _, _, err := fetchFirst(nil); err == nil {
		t.Error("an empty URL list answered without an error")
	}
}
