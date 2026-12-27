// Package meminfo tells how much RAM the router has. On one with 128 MB a few
// things are done differently: the programs are installed unpacked
// (internal/xraycore, install.sh), xray gets smaller buffers and a memory limit
// (internal/failover).
package meminfo

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// smallRAM separates the routers with 128 MB, whose MemTotal is about 120, from
// those with 256 MB, which report about 245. install.sh has the same number.
const smallRAM = 180 << 20

// path is a variable for the tests.
var path = "/proc/meminfo"

// Read returns the memory of the router and how much of it a program could still
// get, in bytes.
func Read() (total, available int64, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = n << 10
		case "MemAvailable:":
			available = n << 10
		}
	}
	if total == 0 {
		return 0, 0, fmt.Errorf("no MemTotal in %s", path)
	}
	return total, available, nil
}

// Small reports whether this is a router with 128 MB of RAM or less. One that
// does not say (a dev machine) is not.
func Small() bool {
	total, _, err := Read()
	return err == nil && total < smallRAM
}
