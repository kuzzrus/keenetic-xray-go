package main

import (
	"context"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
)

// Only the classifier goroutine touches State. Discard missing timers
// instead of replaying old destinations after an explicit off/on or flush.
// Entries still in the kernel keep exactly their remaining lifetime.
type adaptiveMembership struct {
	next     time.Time
	revision uint64
	ready    bool
}

func (m *adaptiveMembership) sync(ctx context.Context, state *classifier.State, now time.Time, revision uint64,
	list func(context.Context, string) ([]string, error), logf func(string, ...any)) bool {
	if m.revision == revision && now.Before(m.next) {
		return m.ready
	}
	m.revision = revision
	cctx, cancel := context.WithTimeout(ctx, adaptiveRouteOpTimeout)
	defer cancel()
	members, err := list(cctx, adaptiveRouteIPSet)
	if err != nil {
		// An unreadable set is not an empty set. Avoid resetting flows
		// on the strength of stale state until we have a good snapshot.
		m.next, m.ready = now.Add(5*time.Second), false
		logf("adaptive-route: reading ipset membership failed, will retry: %v", err)
		return false
	}
	forgetMissing(state, members)
	m.next, m.ready = now.Add(reconcileInterval), true
	return true
}

func forgetMissing(state *classifier.State, members []string) {
	for _, addr := range state.DropMissing(members) {
		adaptiveroute.ForgetNote(addr)
	}
}
