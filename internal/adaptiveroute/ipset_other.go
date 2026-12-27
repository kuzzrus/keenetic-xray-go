//go:build !linux

package adaptiveroute

import (
	"errors"
	"time"
)

func addOverNetlink(string, string, time.Duration) error { return errors.New("ipset: Linux only") }
