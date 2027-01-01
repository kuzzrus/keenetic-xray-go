package keenetic

import (
	"errors"
	"net"
	"slices"
	"testing"
)

func TestLANSubnet(t *testing.T) {
	addr := func(cidr string) net.Addr {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	held := []net.Addr{
		addr("127.0.0.1/8"), addr("fe80::1/64"), addr("10.1.30.1/24"),
		addr("192.168.4.1/22"), addr("192.168.1.1/24"), addr("172.16.0.1/16"),
		addr("10.8.0.1/32"), addr("10.9.0.1/31"), addr("10.200.0.1/4"),
		&net.IPAddr{IP: net.ParseIP("192.168.77.1")},
	}
	for _, c := range []struct {
		name, ip, want string
		addrs          []net.Addr
		err            error
	}{
		{"the kernel's mask", "192.168.4.1", "192.168.4.0/22", held, nil},
		{"a /24", "192.168.1.1", "192.168.1.0/24", held, nil},
		{"a /16", "172.16.0.1", "172.16.0.0/16", held, nil},
		{"an address that no interface holds", "192.168.50.1", "192.168.50.0/24", held, nil},
		{"a point-to-point address", "10.8.0.1", "10.8.0.0/24", held, nil},
		{"two addresses and no room for a client", "10.9.0.1", "10.9.0.0/24", held, nil},
		{"wider than any private network", "10.200.0.1", "10.200.0.0/24", held, nil},
		{"an address without a mask", "192.168.77.1", "192.168.77.0/24", held, nil},
		{"the interfaces cannot be read", "192.168.4.1", "192.168.4.0/24", nil, errors.New("no")},
	} {
		interfaceAddrs = func() ([]net.Addr, error) { return c.addrs, c.err }
		if got := LANSubnet(net.ParseIP(c.ip)); got == nil || got.String() != c.want {
			t.Errorf("%s: LANSubnet(%s) = %v, want %s", c.name, c.ip, got, c.want)
		}
	}
	interfaceAddrs = net.InterfaceAddrs
	if got := LANSubnet(net.ParseIP("fd00::1")); got != nil {
		t.Errorf("an IPv6 address: %v, want none", got)
	}
}

func TestInterfaceHasPublicIPv6(t *testing.T) {
	defer func(f func(string) ([]net.Addr, error)) { addrsOfInterface = f }(addrsOfInterface)
	addr := func(cidr string) net.Addr {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	for _, c := range []struct {
		name  string
		addrs []net.Addr
		err   error
		want  bool
	}{
		{"IPv4 alone", []net.Addr{addr("192.168.1.1/24")}, nil, false},
		{"and what every bridge has", []net.Addr{addr("192.168.1.1/24"), addr("fe80::1/64")}, nil, false},
		{"a network of one's own", []net.Addr{addr("192.168.1.1/24"), addr("fe80::1/64"), addr("fd12:3456::1/64")}, nil, false},
		{"a prefix from the provider", []net.Addr{addr("192.168.1.1/24"), addr("fe80::1/64"), addr("2a02:6b8::1/64")}, nil, true},
		{"no such device", nil, errors.New("no such network interface"), false},
	} {
		addrsOfInterface = func(string) ([]net.Addr, error) { return c.addrs, c.err }
		// "Could not be read" is said as that, not as "there is none".
		if got, err := InterfaceHasPublicIPv6("br0"); got != c.want || (err != nil) != (c.err != nil) {
			t.Errorf("%s: %v, %v; want %v, and an error: %v", c.name, got, err, c.want, c.err != nil)
		}
	}
}

// Every range of addresses on the interface is a network whose devices come in
// by it. Not what is no LAN's: a /32, and IPv6.
func TestInterfaceSubnets(t *testing.T) {
	defer func(f func(string) ([]net.Addr, error)) { addrsOfInterface = f }(addrsOfInterface)
	addr := func(cidr string) net.Addr {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	addrsOfInterface = func(name string) ([]net.Addr, error) {
		if name != "br0" {
			return nil, errors.New("no such network interface")
		}
		return []net.Addr{addr("192.168.5.1/22"), addr("fe80::1/64"), addr("10.44.0.1/24"), addr("172.16.0.9/32")}, nil
	}
	var got []string
	for _, n := range InterfaceSubnets("br0") {
		got = append(got, n.String())
	}
	if want := []string{"192.168.4.0/22", "10.44.0.0/24"}; !slices.Equal(got, want) {
		t.Errorf("InterfaceSubnets = %v, want %v", got, want)
	}
	if got := InterfaceSubnets("br9"); got != nil {
		t.Errorf("of a device that is not there: %v", got)
	}
}
