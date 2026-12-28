package adaptiveroute

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"syscall"
	"testing"
	"time"
)

// The bytes are what `ipset add zz_test_set 198.51.100.7 timeout 1800 -exist`
// sends (strace, ipset 7), but for the version of the protocol, which has to be
// one that every kernel speaks, for the CIDR, which the tool leaves out here, and
// for the number of a line in a file.
func TestIPSetAddMessage(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("written down on a little-endian machine")
	}
	head := "0906 0500 01000000 00000000" + // add, a request with an acknowledgement
		"02000000" + // IPv4
		"05000100 06000000" + // the version
		"10000200 7a7a5f746573745f73657400" // the set
	for ip, c := range map[string]struct {
		ttl  time.Duration
		want string
	}{
		"198.51.100.7":   {30 * time.Minute, "4c000000" + head + "20000780" + "0c000180 08000140 c6336407" + "05000300 20000000" + "08000640 00000708"},
		"203.0.113.0/24": {0, "44000000" + head + "18000780" + "0c000180 08000140 cb007100" + "05000300 18000000"},
	} {
		got, err := ipsetAddMessage("zz_test_set", ip, c.ttl)
		if err != nil {
			t.Fatal(err)
		}
		want, err := hex.DecodeString(string(bytes.ReplaceAll([]byte(c.want), []byte(" "), nil)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s:\n got %x\nwant %x", ip, got, want)
		}
	}
	for _, ip := range []string{"", "example.com", "2001:db8::1", "2001:db8::/32", "0.0.0.0/0"} {
		if _, err := ipsetAddMessage("s", ip, 0); err == nil {
			t.Errorf("%q: no error", ip)
		}
	}
}

func TestNetlinkVerdict(t *testing.T) {
	answer := func(typ uint16, code int32) []byte {
		b := make([]byte, 36)
		binary.NativeEndian.PutUint16(b[4:], typ)
		binary.NativeEndian.PutUint32(b[syscall.NLMSG_HDRLEN:], uint32(code))
		return b
	}
	if err := netlinkVerdict(answer(syscall.NLMSG_ERROR, 0)); err != nil {
		t.Error("done, but", err)
	}
	for name, b := range map[string][]byte{
		"no such set": answer(syscall.NLMSG_ERROR, -int32(syscall.ENOENT)),
		"other news":  answer(syscall.NLMSG_DONE, 0),
		"too short":   {1, 2, 3},
	} {
		if netlinkVerdict(b) == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
