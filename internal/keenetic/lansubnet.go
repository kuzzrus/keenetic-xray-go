package keenetic

import "net"

// interfaceAddrs is net.InterfaceAddrs, replaceable in tests.
var interfaceAddrs = net.InterfaceAddrs

// A home network is no wider than the widest private block and has room for
// somebody besides the router. A mask outside that is not one of a LAN.
const minLANPrefix, maxLANPrefix = 8, 30

// LANSubnet returns the network that lanIP, the router's address in the LAN, is
// in: with the mask the kernel has for that address, or as a /24 where it has
// none to show (an address given by hand that no interface holds, a mask that
// cannot be a LAN's).
//
// Adaptive routing asks this to tell the clients' connections from the rest.
// It used to assume the /24 whatever the mask. In a /22 that left three clients
// in four redirected by the rule, which goes by the interface, with nobody
// watching whether it helped them.
func LANSubnet(lanIP net.IP) *net.IPNet {
	v4 := lanIP.To4()
	if v4 == nil {
		return nil
	}
	ones := 24
	if addrs, err := interfaceAddrs(); err == nil {
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || !n.IP.Equal(v4) {
				continue
			}
			if o, bits := n.Mask.Size(); bits == 32 && o >= minLANPrefix && o <= maxLANPrefix {
				ones = o
			}
			break
		}
	}
	mask := net.CIDRMask(ones, 32)
	return &net.IPNet{IP: v4.Mask(mask), Mask: mask}
}

// addrsOfInterface is the addresses of one kernel device, replaceable in tests.
var addrsOfInterface = func(name string) ([]net.Addr, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return ifi.Addrs()
}

// InterfaceSubnets returns the IPv4 networks that the kernel device name has
// an address in, those with a mask that a LAN can have. A home network's
// interface may hold more than one address -- a second range added for a group
// of devices -- and all of them come in by it, which is what the redirect rule
// goes by.
func InterfaceSubnets(name string) []*net.IPNet {
	addrs, err := addrsOfInterface(name)
	if err != nil {
		return nil
	}
	var out []*net.IPNet
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil {
			continue
		}
		ones, bits := n.Mask.Size()
		if bits != 32 || ones < minLANPrefix || ones > maxLANPrefix {
			continue
		}
		mask := net.CIDRMask(ones, 32)
		out = append(out, &net.IPNet{IP: n.IP.To4().Mask(mask), Mask: mask})
	}
	return out
}

// InterfaceHasPublicIPv6 reports whether the kernel device name holds an IPv6
// address that the internet can be reached from: the sign that the devices
// behind it have one too, and may go to a site by IPv6. Link-local and
// unique-local addresses are on every bridge and lead nowhere.
//
// Adaptive routing is IPv4 only, so what it says about a site then holds for
// one of the two ways there. The diagnostics and `explain` say so.
//
// An error is the addresses that could not be read: that is not "there is
// none", which is what the diagnostics used to make of it.
func InterfaceHasPublicIPv6(name string) (bool, error) {
	addrs, err := addrsOfInterface(name)
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() != nil {
			continue
		}
		if n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
			return true, nil
		}
	}
	return false, nil
}
