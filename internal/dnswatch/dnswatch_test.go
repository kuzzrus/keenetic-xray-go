package dnswatch

import (
	"encoding/binary"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// reply builds the answer to a question for name.
func reply(t *testing.T, name string, typ dnsmessage.Type, h dnsmessage.Header, answers func(*dnsmessage.Builder)) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	must(t, b.StartQuestions())
	must(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}))
	must(t, b.StartAnswers())
	if answers != nil {
		answers(&b)
	}
	msg, err := b.Finish()
	must(t, err)
	return msg
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rr(name string) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 60}
}

func dgram(sport uint16, msg []byte) []byte {
	p := make([]byte, 8, 8+len(msg))
	binary.BigEndian.PutUint16(p, sport)
	binary.BigEndian.PutUint16(p[2:], 40000)
	binary.BigEndian.PutUint16(p[4:], uint16(8+len(msg)))
	return append(p, msg...)
}

// overIPv4 is dgram on its way from the router to 192.168.1.50, with four bytes of
// IP options to make sure that nobody counts on there being none.
func overIPv4(d []byte) []byte {
	p := make([]byte, 24, 24+len(d))
	p[0], p[9] = 0x46, 17
	binary.BigEndian.PutUint16(p[2:], uint16(24+len(d)))
	copy(p[12:], []byte{192, 168, 1, 1})
	copy(p[16:], []byte{192, 168, 1, 50})
	return append(p, d...)
}

func overIPv6(d []byte) []byte {
	p := make([]byte, 40, 40+len(d))
	p[0], p[6] = 0x60, 17
	return append(p, d...)
}

var good = dnsmessage.Header{Response: true}

// twoAddresses is what a site behind a CDN answers with.
func twoAddresses(b *dnsmessage.Builder) {
	_ = b.CNAMEResource(rr("www.example.com."), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("example.com.cdn.example.net.")})
	_ = b.AResource(rr("example.com.cdn.example.net."), dnsmessage.AResource{A: [4]byte{198, 51, 100, 1}})
	_ = b.AResource(rr("example.com.cdn.example.net."), dnsmessage.AResource{A: [4]byte{198, 51, 100, 2}})
}

func TestParse(t *testing.T) {
	msg := reply(t, "WWW.Example.com.", dnsmessage.TypeA, good, twoAddresses)
	want := Answer{Client: "192.168.1.50", Name: "www.example.com", Addrs: []string{"198.51.100.1", "198.51.100.2"}}
	if got, ok := Parse(overIPv4(dgram(53, msg))); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("over IPv4: %+v, %v, want %+v", got, ok, want)
	}
	want.Client = ""
	if got, ok := Parse(overIPv6(dgram(53, msg))); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("over IPv6: %+v, %v, want %+v", got, ok, want)
	}
	// Cut short, it still says what it says. The header knows nothing of that, so
	// the lengths have to be right.
	want.Client, want.Addrs = "192.168.1.50", want.Addrs[:1]
	if got, ok := Parse(overIPv4(dgram(53, msg[:len(msg)-3]))); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("cut short: %+v, %v, want %+v", got, ok, want)
	}
}

func TestParse_NothingOfInterest(t *testing.T) {
	one := func(b *dnsmessage.Builder) {
		_ = b.AResource(rr("www.example.com."), dnsmessage.AResource{A: [4]byte{198, 51, 100, 1}})
	}
	msg := reply(t, "www.example.com.", dnsmessage.TypeA, good, one)
	fragment := overIPv4(dgram(53, msg))
	fragment[6] = 0x20
	tcp := overIPv4(dgram(53, msg))
	tcp[9] = 6
	tooLong := overIPv4(dgram(53, msg))
	binary.BigEndian.PutUint16(tooLong[28:], 1000)
	for name, p := range map[string][]byte{
		"a question":              overIPv4(dgram(53, reply(t, "www.example.com.", dnsmessage.TypeA, dnsmessage.Header{}, nil))),
		"no such name":            overIPv4(dgram(53, reply(t, "www.example.com.", dnsmessage.TypeA, dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeNameError}, nil))),
		"no addresses":            overIPv4(dgram(53, reply(t, "www.example.com.", dnsmessage.TypeA, good, nil))),
		"about IPv6 addresses":    overIPv4(dgram(53, reply(t, "www.example.com.", dnsmessage.TypeAAAA, good, one))),
		"a name without a dot":    overIPv4(dgram(53, reply(t, "printer.", dnsmessage.TypeA, good, one))),
		"a name that is no name":  overIPv4(dgram(53, reply(t, "www example.com.", dnsmessage.TypeA, good, one))),
		"not from a DNS server":   overIPv4(dgram(5353, msg)),
		"in fragments":            fragment,
		"TCP":                     tcp,
		"longer than it can be":   tooLong,
		"not DNS":                 overIPv4(dgram(53, []byte("what is this"))),
		"an IPv4 header, cut off": {0x45, 0, 0, 40},
		"an IPv6 header, cut off": {0x60, 0, 0, 40},
		"nothing at all":          {},
	} {
		if a, ok := Parse(p); ok {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(overIPv4(dgram(53, []byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 1, 'b', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 1})))
	f.Fuzz(func(t *testing.T, p []byte) {
		a, ok := Parse(p)
		if ok && (a.Name == "" || len(a.Addrs) == 0) {
			t.Errorf("%+v", a)
		}
	})
}
