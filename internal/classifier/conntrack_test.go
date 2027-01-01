package classifier

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseConntrackLine_TCP(t *testing.T) {
	// Real nf_conntrack shape: <nfproto> <nfproto_num> tcp 6 <timeout>
	// <state> src=... dst=... sport=... dport=... [reply tuple] mark=...
	line := "ipv4     2 tcp      6 108 ESTABLISHED src=192.168.1.5 dst=1.2.3.4 " +
		"sport=54321 dport=443 src=1.2.3.4 dst=192.168.1.5 sport=443 dport=54321 " +
		"[ASSURED] mark=0 use=1"
	f, ok := ParseConntrackLine(line)
	if !ok {
		t.Fatal("expected a valid parse")
	}
	if f.L4Proto != 6 || f.Proto != "tcp" {
		t.Errorf("proto = %d/%q, want 6/tcp", f.L4Proto, f.Proto)
	}
	if f.TCPState != "ESTABLISHED" {
		t.Errorf("TCPState = %q, want ESTABLISHED", f.TCPState)
	}
	if f.Src != "192.168.1.5" || f.Dst != "1.2.3.4" {
		t.Errorf("src/dst = %q/%q, want the ORIGINAL-direction tuple only", f.Src, f.Dst)
	}
	if f.SPort != 54321 || f.DPort != 443 {
		t.Errorf("sport/dport = %d/%d, want 54321/443", f.SPort, f.DPort)
	}
	if f.RSPort != 443 || f.RDPort != 54321 {
		t.Errorf("reply sport/dport = %d/%d, want 443/54321 (the second occurrence)", f.RSPort, f.RDPort)
	}
	if f.RDst != "192.168.1.5" {
		t.Errorf("reply dst = %q, want 192.168.1.5 (the second occurrence)", f.RDst)
	}
	if f.CTMark != 0 {
		t.Errorf("CTMark = %d, want 0", f.CTMark)
	}
}

func TestParseConntrackLine_UDP(t *testing.T) {
	line := "ipv4     2 udp      17 29 src=192.168.1.5 dst=8.8.8.8 sport=1111 dport=443 " +
		"src=8.8.8.8 dst=192.168.1.5 sport=443 dport=1111 packets=5 bytes=600 " +
		"packets=3 bytes=400 mark=0x10000000 use=1"
	f, ok := ParseConntrackLine(line)
	if !ok {
		t.Fatal("expected a valid parse")
	}
	if f.L4Proto != 17 || f.TCPState != "" {
		t.Errorf("l4proto/state = %d/%q, want 17/empty (udp has no state field)", f.L4Proto, f.TCPState)
	}
	if f.OP != 5 || f.OB != 600 || f.RP != 3 || f.RB != 400 {
		t.Errorf("op/ob/rp/rb = %d/%d/%d/%d, want 5/600/3/400", f.OP, f.OB, f.RP, f.RB)
	}
	if !f.HasReply {
		t.Error("HasReply should be true when rp > 0")
	}
	if f.CTMark != 0x10000000 {
		t.Errorf("CTMark = %#x, want 0x10000000 (hex mark= parsing)", f.CTMark)
	}
}

func TestParseConntrackLine_FastNAT(t *testing.T) {
	line := "ipv4     2 tcp      6 108 ESTABLISHED src=192.168.1.5 dst=1.2.3.4 " +
		"sport=1 dport=443 [FASTNAT] mark=0"
	f, ok := ParseConntrackLine(line)
	if !ok {
		t.Fatal("expected a valid parse")
	}
	if !f.FastNAT {
		t.Error("FastNAT should be true when a token contains FASTNAT")
	}
}

func TestParseConntrackLine_Invalid(t *testing.T) {
	for _, line := range []string{
		"",
		"garbage without any recognizable fields",
		"ipv4 2 tcp 6 108 ESTABLISHED sport=1 dport=2", // no src=/dst=
	} {
		if _, ok := ParseConntrackLine(line); ok {
			t.Errorf("line %q: expected an invalid parse", line)
		}
	}
}

func TestScanConntrack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nf_conntrack")
	content := "ipv4     2 tcp      6 108 SYN_SENT src=192.168.1.5 dst=1.2.3.4 sport=1 dport=443 mark=0\n" +
		"this line has no src/dst and should be skipped\n" +
		"ipv4     2 udp      17 29 src=192.168.1.5 dst=8.8.8.8 sport=2 dport=53 mark=0\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	flows, err := ScanConntrack(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 2 {
		t.Fatalf("flows = %v, want 2 (the invalid line must be skipped)", flows)
	}
	if flows[0].Dst != "1.2.3.4" || flows[1].Dst != "8.8.8.8" {
		t.Errorf("flows = %+v", flows)
	}
}

func TestScanConntrack_MissingFile(t *testing.T) {
	if _, err := ScanConntrack(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("expected an error for a missing file")
	}
	if _, err := ScanWebConntrack(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("ScanWebConntrack: expected an error for a missing file")
	}
}

// ScanWebConntrack must hand the passes exactly the flows that State.look would
// have picked out of a full scan: no more, and above all no fewer.
func TestScanWebConntrack(t *testing.T) {
	lines := []string{
		"ipv4     2 tcp      6 108 SYN_SENT src=192.168.1.5 dst=1.2.3.4 sport=1 dport=443 mark=0",
		"ipv4     2 tcp      6 108 ESTABLISHED src=192.168.1.5 dst=1.2.3.5 sport=2 dport=80 packets=3 bytes=300 src=1.2.3.5 dst=192.168.1.5 sport=80 dport=2 packets=2 bytes=200 [ASSURED] mark=0 use=1",
		"ipv4     2 udp      17 29 src=192.168.1.5 dst=1.2.3.6 sport=3 dport=443 packets=5 bytes=600 src=1.2.3.6 dst=192.168.1.5 sport=443 dport=3 packets=3 bytes=400 mark=0 use=1",
		// The last token of its line.
		"ipv4     2 tcp      6 108 SYN_SENT src=192.168.1.5 dst=1.2.3.7 sport=4 dport=443",
		// None of these is a web connection.
		"ipv4     2 udp      17 29 src=192.168.1.5 dst=8.8.8.8 sport=5 dport=53 mark=0",
		"ipv4     2 tcp      6 108 ESTABLISHED src=192.168.1.5 dst=1.2.3.8 sport=6 dport=8080 mark=0",
		"ipv4     2 tcp      6 108 ESTABLISHED src=192.168.1.5 dst=1.2.3.9 sport=7 dport=4430 mark=0",
		"ipv4     2 udp      17 29 src=192.168.1.5 dst=1.2.3.10 sport=8 dport=80 mark=0",
		// A torrent peer, reached from a source port that happens to be 443: the
		// port is in the line, but as the reply's.
		"ipv4     2 tcp      6 108 ESTABLISHED src=192.168.1.5 dst=1.2.3.11 sport=443 dport=51413 src=1.2.3.11 dst=192.168.1.5 sport=51413 dport=443 mark=0",
		"this line has no src/dst and should be skipped dport=443 ",
		"ipv4     2 icmp     1 29 src=192.168.1.5 dst=1.2.3.12 type=8 code=0 id=1 mark=0",
	}
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	all, err := ScanConntrack(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, f := range all {
		if (f.L4Proto == 6 || f.L4Proto == 17) && promotableDst(f.L4Proto == 17, f.DPort) {
			want = append(want, flowKey(f))
		}
	}
	if len(want) != 4 {
		t.Fatalf("setup: %d web flows in the full scan, want 4: %v", len(want), want)
	}

	web, err := ScanWebConntrack(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range web {
		got = append(got, flowKey(f))
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("ScanWebConntrack =\n%s\nwant what a full scan leaves after the port filter:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if web[1].OP != 3 || web[1].RB != 200 || web[2].RP != 3 {
		t.Errorf("the flows it keeps must be parsed in full, got %+v", web)
	}
}

// conntrackTable writes a table of n connections, one in webEvery of them to a web
// port: what a router with a torrent client has.
func conntrackTable(tb testing.TB, n, webEvery int) string {
	tb.Helper()
	var b strings.Builder
	for i := 0; i < n; i++ {
		dport := 6881 + i%1000
		if i%webEvery == 0 {
			dport = 443
		}
		fmt.Fprintf(&b, "ipv4     2 tcp      6 1197 ESTABLISHED src=192.168.1.%d dst=203.0.%d.%d sport=%d dport=%d packets=12 bytes=3456 "+
			"src=203.0.%d.%d dst=198.51.100.7 sport=%d dport=%d packets=10 bytes=5000 [ASSURED] mark=0 use=2\n",
			2+i%200, i/250, i%250, 10000+i%50000, dport, i/250, i%250, dport, 10000+i%50000)
	}
	path := filepath.Join(tb.TempDir(), "nf_conntrack")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		tb.Fatal(err)
	}
	return path
}

func TestScanWebConntrack_SkipsTheRest(t *testing.T) {
	path := conntrackTable(t, 2000, 20)
	all, err := ScanConntrack(path)
	if err != nil || len(all) != 2000 {
		t.Fatalf("ScanConntrack = %d flows, %v; want 2000", len(all), err)
	}
	web, err := ScanWebConntrack(path)
	if err != nil || len(web) != 100 {
		t.Fatalf("ScanWebConntrack = %d flows, %v; want the 100 to port 443", len(web), err)
	}
}

// go test -bench ScanConntrack -benchmem ./internal/classifier/
func BenchmarkScanConntrack(b *testing.B) {
	path := conntrackTable(b, 10000, 20)
	for _, bc := range []struct {
		name string
		scan func(string) ([]Flow, error)
	}{{"all", ScanConntrack}, {"web", ScanWebConntrack}} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := bc.scan(path); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
