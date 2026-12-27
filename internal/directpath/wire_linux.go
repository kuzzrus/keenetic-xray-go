package directpath

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

// tcpInfo is the TCP_INFO socket option, the same number on every architecture.
const tcpInfo = 11

// readWire asks the kernel how conn is doing (struct tcp_info in linux/tcp.h).
// The counters at the end of the part read here are from Linux 4.2; the routers
// run 4.9 and later.
func readWire(conn net.Conn) (w wireState, ok bool) {
	tc, isTCP := conn.(*net.TCPConn)
	if !isTCP {
		return w, false
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return w, false
	}
	var b [144]byte
	n := uint32(len(b))
	var errno syscall.Errno
	if err := rc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, tcpInfo,
			uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil || errno != 0 || int(n) < len(b) {
		return w, false
	}
	u32 := func(at int) int { return int(binary.NativeEndian.Uint32(b[at:])) }
	return wireState{
		open:    b[0] == 1 || b[0] == 8,              // tcpi_state: ESTABLISHED or CLOSE_WAIT
		retries: int(b[2]),                           // tcpi_retransmits
		unacked: u32(24),                             // tcpi_unacked
		acked:   binary.NativeEndian.Uint64(b[120:]), // tcpi_bytes_acked
		sent:    u32(136) - u32(100),                 // tcpi_segs_out - tcpi_total_retrans
	}, true
}
