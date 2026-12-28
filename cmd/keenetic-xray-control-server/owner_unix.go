//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// giveToDirOwner hands path to the owner of its directory. setup is run as root,
// and the service, which runs as a user of its own, could not read what root has
// written with mode 0600. For anyone but root it does nothing.
func giveToDirOwner(path string) {
	if os.Geteuid() != 0 {
		return
	}
	info, err := os.Stat(filepath.Dir(path))
	if err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			err = os.Lchown(path, int(st.Uid), int(st.Gid))
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "keenetic-xray-control-server: warning: the service may be unable to read %s: %v\n", path, err)
	}
}
