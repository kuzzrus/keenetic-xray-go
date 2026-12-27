package adaptiveroute

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Adding to the redirect set without starting the ipset tool. A client connects
// a millisecond or two after it was told the address, and to start a process
// alone takes longer than that. What goes to the kernel is the same that the tool
// sends for `ipset add <set> <address> timeout <seconds> -exist`.

// From linux/netfilter/nfnetlink.h and linux/netfilter/ipset/ip_set.h.
const (
	nfnlSubsysIPSet = 6
	ipsetCmdAdd     = 9
	ipsetProtocol   = 6

	ipsetAttrProtocol = 1
	ipsetAttrSetName  = 2
	ipsetAttrData     = 7

	// within ipsetAttrData
	ipsetAttrIP      = 1
	ipsetAttrCIDR    = 3
	ipsetAttrTimeout = 6

	// within ipsetAttrIP
	ipsetAttrIPv4 = 1

	nlaNested       = 0x8000
	nlaNetByteorder = 0x4000
)

// ipsetAnswerWithin is a formality: the kernel answers before send returns.
const ipsetAnswerWithin = 2 * time.Second

func addOverNetlink(setName, ip string, ttl time.Duration) error {
	msg, err := ipsetAddMessage(setName, ip, ttl)
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval(int64(ipsetAnswerWithin))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	kernel := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, kernel); err != nil {
		return err
	}
	if err := syscall.Sendto(fd, msg, 0, kernel); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	return netlinkVerdict(buf[:n])
}

// ipsetAddMessage builds the request. ip is an address or a network.
func ipsetAddMessage(setName, ip string, ttl time.Duration) ([]byte, error) {
	bits := 32
	addr := net.ParseIP(ip)
	if addr == nil {
		_, n, err := net.ParseCIDR(ip)
		if err != nil {
			return nil, err
		}
		addr = n.IP
		bits, _ = n.Mask.Size()
	}
	v4 := addr.To4()
	if v4 == nil || bits == 0 {
		return nil, fmt.Errorf("%q: not an IPv4 address or network", ip)
	}

	data := attr(ipsetAttrIP|nlaNested, attr(ipsetAttrIPv4|nlaNetByteorder, v4))
	data = append(data, attr(ipsetAttrCIDR, []byte{byte(bits)})...)
	if ttl > 0 {
		data = append(data, attr(ipsetAttrTimeout|nlaNetByteorder, binary.BigEndian.AppendUint32(nil, uint32(ttl/time.Second)))...)
	}

	msg := make([]byte, syscall.NLMSG_HDRLEN, 128)
	msg = append(msg, syscall.AF_INET, 0, 0, 0) // struct nfgenmsg
	msg = append(msg, attr(ipsetAttrProtocol, []byte{ipsetProtocol})...)
	msg = append(msg, attr(ipsetAttrSetName, append([]byte(setName), 0))...)
	msg = append(msg, attr(ipsetAttrData|nlaNested, data)...)
	binary.NativeEndian.PutUint32(msg[0:], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:], nfnlSubsysIPSet<<8|ipsetCmdAdd)
	binary.NativeEndian.PutUint16(msg[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:], 1) // the only one on this socket
	return msg, nil
}

// attr is one netlink attribute, padded.
func attr(typ uint16, value []byte) []byte {
	size := 4 + len(value)
	b := make([]byte, (size+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(size))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], value)
	return b
}

// netlinkVerdict reads the kernel's answer.
func netlinkVerdict(b []byte) error {
	if len(b) < syscall.NLMSG_HDRLEN+4 || binary.NativeEndian.Uint16(b[4:]) != syscall.NLMSG_ERROR {
		return errors.New("ipset: unexpected answer from the kernel")
	}
	if code := int32(binary.NativeEndian.Uint32(b[syscall.NLMSG_HDRLEN:])); code != 0 {
		return fmt.Errorf("ipset: the kernel says %d", code)
	}
	return nil
}
