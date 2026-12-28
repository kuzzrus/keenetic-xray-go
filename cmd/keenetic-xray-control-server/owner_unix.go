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
// written with mode 0600. It leaves alone what is not like that: a file of somebody
// else, or one in a directory of root, such as a key that config.json names elsewhere.
func giveToDirOwner(path string) {
	if os.Geteuid() != 0 {
		return
	}
	file, err := os.Lstat(path)
	if err != nil {
		return // not written
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return
	}
	f, ok1 := file.Sys().(*syscall.Stat_t)
	d, ok2 := dir.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || f.Uid != 0 || d.Uid == 0 {
		return
	}
	if err := os.Lchown(path, int(d.Uid), int(d.Gid)); err != nil {
		fmt.Fprintf(os.Stderr, "keenetic-xray-control-server: warning: the service may be unable to read %s: %v\n", path, err)
	}
}
