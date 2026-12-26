package diskspace

import (
	"os"
	"syscall"
	"testing"
)

// The number is ours to get right: the kernel must know it and take the
// descriptor of a directory.
func TestSyncfsNumber(t *testing.T) {
	if syncfsNumber == 0 {
		t.Skip("no number for this architecture")
	}
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, errno := syscall.Syscall(syncfsNumber, f.Fd(), 0, 0); errno != 0 {
		t.Errorf("syncfs on a directory: %v", errno)
	}
	if _, _, errno := syscall.Syscall(syncfsNumber, ^uintptr(0), 0, 0); errno != syscall.EBADF {
		t.Errorf("syncfs(-1) = %v, want EBADF: another call has this number", errno)
	}
}
