package l7sni

import (
	"testing"
	"time"
)

// Everything in this package reads bytes chosen by whoever sent the packet,
// on a router, in a process that also keeps the tunnel up. Whatever comes, it
// gets an answer and not a panic, and a name that comes out is a name: it is
// matched against lists and written to a log that people read.

func checkName(t *testing.T, host string) {
	t.Helper()
	if host == "" {
		return
	}
	if n, ok := NormalizeHostname(host); !ok || n != host {
		t.Errorf("a name that is no hostname came out: %q", host)
	}
}

func FuzzParseQUICInitial(f *testing.F) {
	dcid := mustHex(f, "8394c8f03e515708")
	hello := buildClientHelloMsg("example.com")
	f.Add(buildInitial(f, QUICVersion1, dcid, 2, cryptoFrame(0, hello), 1200))
	f.Add(buildInitial(f, QUICVersion2, dcid, 1, concat(pingFrame(), cryptoFrame(0, hello)), 1200))
	f.Add(buildInitial(f, QUICVersion1, dcid, 0, concat(ackFrame(true, 3), cryptoFrame(5, hello[5:])), 1200))
	f.Add([]byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3})
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 0x40, 0x14})
	f.Fuzz(func(t *testing.T, p []byte) {
		in, st := ParseQUICInitial(p)
		if st != QUICOK && st != QUICMalformed && len(in.Fragments) != 0 {
			t.Errorf("status %d came with %d fragments", st, len(in.Fragments))
		}
		feedFragments(t, in.Fragments)
	})
}

// The packet has to pass AES-GCM before its frames are read, which a fuzzer
// does not get past by changing bytes. So the frames are fuzzed on their own:
// a sender who does the arithmetic puts anything it likes in them.
func FuzzCryptoFragments(f *testing.F) {
	hello := buildClientHelloMsg("example.com")
	f.Add(cryptoFrame(0, hello))
	f.Add(concat(paddingFrames(7), pingFrame(), cryptoFrame(0, hello[:40]), ackFrame(false, 2), cryptoFrame(40, hello[40:])))
	f.Add(concat(ackFrame(true, 300), cryptoFrame(1<<40, []byte{1})))
	f.Add([]byte{0x06, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x01})
	f.Add([]byte{0x02, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0})
	f.Fuzz(func(t *testing.T, plain []byte) {
		frags, _ := cryptoFragments(plain)
		total := 0
		for _, fr := range frags {
			total += len(fr.Data)
		}
		if total > len(plain) {
			t.Errorf("%d bytes of CRYPTO data out of a payload of %d", total, len(plain))
		}
		feedFragments(t, frags)
	})
}

// feedFragments sends fragments where the capture sends them: to the
// reassembler, twice over as a flight in two datagrams, and what that gives
// back to the ClientHello parser.
func feedFragments(t *testing.T, frags []CryptoFragment) {
	t.Helper()
	r := NewQUICReassembler(time.Minute, 4)
	now := time.Unix(1700000000, 0)
	for i := 0; i < 2; i++ {
		hs, done := r.Feed(FlowKey{}, frags, now)
		if !done {
			continue
		}
		info, _ := ParseClientHello(hs)
		checkName(t, info.Host)
	}
	r.Expire(now.Add(time.Hour))
	if n := r.Len(); n != 0 {
		t.Errorf("%d flights left after they all expired", n)
	}
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(buildClientHelloMsg("example.com"))
	f.Add(buildClientHelloMsg("example.com", encodeExt(extTypeEncryptedClientHello, []byte{0, 1, 2})))
	f.Add(buildClientHelloMsg(""))
	f.Add(buildClientHelloMsg("example.com..")) // what this found: it came out as "example.com."
	f.Add([]byte{0x01, 0, 0, 0})
	f.Fuzz(func(t *testing.T, hs []byte) {
		info, ok := ParseClientHello(hs)
		if !ok && info != (ClientHelloInfo{}) {
			t.Errorf("not a ClientHello, and yet: %+v", info)
		}
		checkName(t, info.Host)
	})
}

// FuzzPacket is a captured packet from the IP header on: what NFLOG hands
// over, as the capture reads it.
func FuzzPacket(f *testing.F) {
	tcp := func(payload []byte) []byte {
		p := make([]byte, 40, 40+len(payload))
		p[0], p[9] = 0x45, 6
		copy(p[12:], []byte{192, 168, 1, 5, 203, 0, 113, 9})
		p[20], p[21], p[22], p[23] = 0xd4, 0x31, 0x01, 0xbb
		p[32] = 5 << 4
		return append(p, payload...)
	}
	hello := buildClientHelloMsg("example.com")
	record := append([]byte{0x16, 0x03, 0x01, byte(len(hello) >> 8), byte(len(hello))}, hello...)
	f.Add(tcp(record))
	f.Add(tcp(record[:60]))
	f.Add(tcp([]byte("GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.COM:8080\r\n\r\n")))
	f.Add(tcp([]byte("GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n")))
	f.Add([]byte{0x45})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _, _, _, _, _, payload, ok := ParseIPv4(pkt)
		if !ok {
			if payload != nil {
				t.Errorf("a packet that was not taken came with %d bytes of payload", len(payload))
			}
			return
		}
		if len(payload) > len(pkt)-28 {
			t.Errorf("%d bytes of payload out of a packet of %d", len(payload), len(pkt))
		}
		if IsTLSClientHello(payload) {
			if n := TLSRecordLen(payload); n < tlsRecordHeaderLen {
				t.Errorf("a record of %d bytes, less than its own header", n)
			}
		}
		info, ok := ExtractTLSInfo(payload)
		if !ok && info != (ClientHelloInfo{}) {
			t.Errorf("no ClientHello, and yet: %+v", info)
		}
		checkName(t, info.Host)
		if host, ok := ExtractTLSSNI(payload); ok != (host != "") {
			t.Errorf("ExtractTLSSNI = %q, %v", host, ok)
		}
		_ = IsHTTPRequest(payload)
		host, ok := ExtractHTTPHost(payload)
		if ok != (host != "") {
			t.Errorf("ExtractHTTPHost = %q, %v", host, ok)
		}
		checkName(t, host)
	})
}
