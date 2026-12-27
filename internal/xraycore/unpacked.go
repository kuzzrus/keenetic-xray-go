package xraycore

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/kuzzrus/keenetic-xray-go/internal/diskspace"
)

// isPacked reports whether the program at path is a UPX-packed one: the packer
// signs its first kilobyte.
func isPacked(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head, _ := io.ReadAll(io.LimitReader(f, 1<<10))
	return bytes.Contains(head, []byte("UPX!"))
}

// onFlash is how much room the core takes once it is there. An unpacked one is
// known by its .gz only, which is close to what a flash that compresses makes of
// it: v26.12.22 for mipsle has, in MB,
//
//	            packed   .gz   unpacked   on UBIFS
//	full          11.0  11.2       36.0       14.6
//	lite           6.7   6.8       20.8        8.7
//	superlite      5.2   5.3       16.0        6.6
func (a *asset) onFlash(compresses bool) int64 {
	n := assetSize(a.resp.ContentLength)
	switch {
	case !a.unpacked:
		return n
	case compresses:
		return n * 13 / 10
	}
	return n * 10 / 3
}

// installed is the core that a new one replaces.
type installed struct {
	path   string
	packed bool
	flash  int64 // what it takes there, and gives back
	ram    int64 // what a copy of it takes in RAM
}

func installedCore(path string) (old installed, ok bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return installed{}, false
	}
	old = installed{path: path, packed: isPacked(path), flash: fi.Size(), ram: fi.Size()}
	if !old.packed {
		old.ram = fi.Size() * 2 / 5
		if diskspace.Compresses(path) { // the table above again, by the other column
			old.flash = fi.Size() * 3 / 7
		}
	}
	return old, true
}

// copyTo keeps a copy of the core, gzipped unless it is packed.
func (old installed) copyTo(dst string) error {
	in, err := os.Open(old.path)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if old.packed {
		_, err = io.Copy(out, in)
	} else {
		zw, _ := gzip.NewWriterLevel(out, gzip.BestSpeed) // the error is about the level
		if _, err = io.Copy(zw, in); err == nil {
			err = zw.Close()
		}
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
	}
	return err
}

// copyCore copies a core, gunzipping it if asked to, and returns how much it wrote:
// no more than one byte over maxAssetBytes. src is read to its end either way.
func copyCore(dst io.Writer, src io.Reader, gunzip bool) (int64, error) {
	if !gunzip {
		return io.Copy(dst, src)
	}
	zr, err := gzip.NewReader(src)
	if err != nil {
		return 0, fmt.Errorf("gunzip: %w", err)
	}
	n, err := io.Copy(dst, io.LimitReader(zr, maxAssetBytes+1))
	if err == nil {
		_, err = io.Copy(io.Discard, src)
	}
	return n, err
}

// NoMemoryError is a verified core that was killed as soon as it was started. That
// is how a router says it has too little RAM left: the kernel finds out when the
// program that asked has already been replaced, and can only send a signal.
type NoMemoryError struct {
	Core string // the asset, e.g. "xray-v26.12.22-linux-mipsle"
	Free int64  // the RAM a program could still get, 0 if unknown
	Err  error
}

func (e *NoMemoryError) Error() string {
	have := ""
	if e.Free > 0 {
		have = fmt.Sprintf(" (%s free)", mib(e.Free))
	}
	return fmt.Sprintf("%s is downloaded and verified, but the kernel killed it at its start, which is what too little RAM looks like%s: %v", e.Core, have, e.Err)
}

func (e *NoMemoryError) Unwrap() error { return e.Err }

// killed reports whether that is what err, from running a core, says: SIGSEGV is
// what execve ends in, SIGKILL is the OOM killer's, and UPX's unpacker exits with
// 127 when it gets no memory.
func killed(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return errors.Is(err, syscall.ENOMEM)
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return ws.Signal() == syscall.SIGSEGV || ws.Signal() == syscall.SIGKILL
	}
	return exit.ExitCode() == 127
}
