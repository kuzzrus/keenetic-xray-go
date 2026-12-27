package directpath

import (
	"io"
	"net"
	"testing"
	"time"
)

func dialRaw(t *testing.T, serve func(net.Conn)) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp4", rawServer(t, serve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The offsets in readWire against the kernel this runs on.
func TestReadWire(t *testing.T) {
	const packets, size = 12, 10
	conn := dialRaw(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	before, ok := readWire(conn)
	if !ok || !before.open {
		t.Fatalf("a new connection: %+v, %v", before, ok)
	}
	for i := 0; i < packets; i++ {
		if _, err := conn.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	var w wireState
	waitFor(t, func() bool { w, _ = readWire(conn); return w.unacked == 0 })
	if sent, acked := w.sent-before.sent, w.acked-before.acked; sent != packets || acked != packets*size || w.retries != 0 || !w.open {
		t.Errorf("after %d packets of %d bytes: %d sent, %d bytes acknowledged, %+v", packets, size, sent, acked, w)
	}
}

func TestReadWireAfterReset(t *testing.T) {
	conn := dialRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1))
		reset(c)
	})
	_, _ = conn.Write([]byte("x"))
	waitFor(t, func() bool { w, ok := readWire(conn); return ok && !w.open })

	if _, ok := readWire(&net.UnixConn{}); ok {
		t.Error("something that is no TCP connection was read")
	}
}
