//go:build !linux

package adaptiveroute

import "context"

// Only Linux runs on the router. Keep test calls serialized elsewhere.
var ruleLock = make(chan struct{}, 1)

func lockRules(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case ruleLock <- struct{}{}:
		return func() { <-ruleLock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
