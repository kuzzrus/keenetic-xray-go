package adaptiveroute

import (
	"context"
	"fmt"
	"os"
	"syscall"
	"time"
)

// The xtables lock only lasts for one command. Hold our own across the
// complete read/delete/add sequence, including callers in the CLI process.
// Each call opens its own descriptor so this also serializes goroutines.
func lockRules(ctx context.Context) (func(), error) {
	f, err := os.OpenFile("/tmp/keenetic-xray-adaptive.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	for ctx.Err() == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			_ = f.Close()
			return nil, fmt.Errorf("locking adaptive rules: %w", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
	_ = f.Close()
	return nil, ctx.Err()
}
