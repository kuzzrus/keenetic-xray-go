//go:build !linux

package directpath

import "net"

// readWire: only Linux is asked, the program runs nowhere else.
func readWire(net.Conn) (wireState, bool) { return wireState{}, false }
