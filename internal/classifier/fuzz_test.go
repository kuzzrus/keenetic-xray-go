package classifier

import (
	"strings"
	"testing"
)

// The kernel writes these lines, twice a second for every connection of the
// router, and the parser cuts them up by hand to keep that cheap. It reads the
// same fields whatever the spacing, and never takes a line with no addresses.
func FuzzParseConntrackLine(f *testing.F) {
	f.Add("ipv4     2 tcp      6 108 ESTABLISHED src=192.168.1.5 dst=1.2.3.4 sport=54321 dport=443 " +
		"src=1.2.3.4 dst=192.168.1.5 sport=443 dport=54321 [ASSURED] mark=0 use=1")
	f.Add("ipv4     2 udp      17 29 src=192.168.1.5 dst=8.8.8.8 sport=1111 dport=443 " +
		"src=8.8.8.8 dst=192.168.1.5 sport=443 dport=1111 packets=5 bytes=600 packets=3 bytes=400 mark=0x10000000 use=1")
	f.Add("ipv4 2 tcp 6 5 SYN_SENT src=10.0.0.2 dst=203.0.113.9 sport=1 dport=443 packets=1 bytes=60 [UNREPLIED] src=203.0.113.9 dst=10.0.0.2 sport=443 dport=1 packets=0 bytes=0 [FASTNAT] mark=0")
	f.Add("src= dst= tcp")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		fl, ok := ParseConntrackLine(line)
		if !ok {
			if fl != (Flow{}) {
				t.Errorf("a line that was not taken left something behind: %+v", fl)
			}
			return
		}
		if fl.Src == "" || fl.Dst == "" || fl.Proto == "" {
			t.Errorf("taken without an address or a protocol: %+v", fl)
		}
		if strings.ContainsAny(fl.Src+fl.Dst+fl.RDst+fl.TCPState, " ") {
			t.Errorf("a field with a space in it: %+v", fl)
		}
		if fl.HasReply != (fl.RP > 0) {
			t.Errorf("HasReply = %v with %d reply packets", fl.HasReply, fl.RP)
		}
	})
}
