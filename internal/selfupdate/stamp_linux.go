package selfupdate

import (
	"fmt"
	"os"
	"syscall"
)

// ProgramStamp tells one installed program from the next at the same path:
// its inode and the time that inode last changed. opkg writes a new file even
// for the very version that is installed, so a stamp that has not changed
// means no install took place. Not the modification time: opkg sets that from
// the package, and a reinstall of the same version would look like nothing.
// "" where the file cannot be looked at.
func ProgramStamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	// The conversions: these fields are 32 bits wide on mipsle, 64 on arm64.
	return fmt.Sprintf("%d:%d.%09d", uint64(st.Ino), int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
}
