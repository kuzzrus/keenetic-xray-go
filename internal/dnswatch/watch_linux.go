package dnswatch

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"
)

// Watcher hears the answers that leave through one interface.
type Watcher struct {
	f   *os.File
	buf []byte
}

// packetOutgoing is PACKET_OUTGOING of linux/if_packet.h, and offPacketType the
// place where a filter finds the type of a packet (SKF_AD_OFF + SKF_AD_PKTTYPE of
// linux/filter.h).
const (
	packetOutgoing = 4
	offPacketType  = 0xfffff000 + 4
)

// filter lets through only UDP from port 53 that leaves through the interface, so
// that nothing else gets here. For what comes in, that is all there is to it. Of
// what leaves, the kernel makes a copy of the header first, whatever the filter
// says: 250 ns a packet on a PC. A packet starts with its IP header.
var filter = []syscall.SockFilter{
	/*  0 */ {Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: offPacketType},
	/*  1 */ {Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: packetOutgoing, Jf: 14},
	/*  2 */ {Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 0},
	/*  3 */ {Code: syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K, K: 0xf0},
	/*  4 */ {Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x40, Jf: 5}, // IPv4, or go to 10
	/*  5 */ {Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 9},
	/*  6 */ {Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: udp, Jf: 9},
	/*  7 */ {Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 0}, // the length of the header
	/*  8 */ {Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 0},
	/*  9 */ {Code: syscall.BPF_JMP | syscall.BPF_JA, K: 4}, // to 14
	/* 10 */ {Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x60, Jf: 5},
	/* 11 */ {Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 6},
	/* 12 */ {Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: udp, Jf: 3},
	/* 13 */ {Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 40},
	/* 14 */ {Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: dnsPort, Jf: 1},
	/* 15 */ {Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},
	/* 16 */ {Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
}

// Open starts listening on iface, the bridge that the clients at home are on.
func Open(iface string) (*Watcher, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	// No protocol yet: nothing is to come in before the filter is in place.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet filter: %w", errno)
	}
	// All protocols, because only that shows what leaves.
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("listening on %s: %w", iface, err)
	}
	return &Watcher{f: os.NewFile(uintptr(fd), "dnswatch "+iface), buf: make([]byte, 4096)}, nil
}

// Read waits for the next answer. After an error the Watcher is of no more use.
func (w *Watcher) Read() (Answer, error) {
	for {
		n, err := w.f.Read(w.buf)
		if err != nil {
			return Answer{}, err
		}
		if a, ok := Parse(w.buf[:n]); ok {
			return a, nil
		}
	}
}

// Close ends a Read that is under way, too.
func (w *Watcher) Close() error { return w.f.Close() }

func htons(v uint16) uint16 {
	b := [2]byte{byte(v >> 8), byte(v)}
	return *(*uint16)(unsafe.Pointer(&b))
}
