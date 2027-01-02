package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/adaptiveroute"
	"github.com/kuzzrus/keenetic-xray-go/internal/classifier"
)

func TestAdaptiveMembershipAfterRestartAndRecreation(t *testing.T) {
	const kept, missing = "198.51.100.1", "198.51.100.2"
	now := time.Now()
	s := classifier.NewState()
	s.OK[0][kept], s.OK[1][missing] = now.Add(time.Hour), now.Add(time.Hour)
	path := filepath.Join(t.TempDir(), "state.json")
	if err := classifier.SaveState(path, s); err != nil {
		t.Fatal(err)
	}
	state, err := classifier.LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	var m adaptiveMembership
	reads := 0
	list := func(context.Context, string) ([]string, error) {
		reads++
		switch reads {
		case 1:
			return nil, errors.New("set not ready")
		case 2:
			return []string{kept}, nil
		default:
			return nil, nil
		}
	}
	syncSet := func(after time.Duration, revision uint64) bool {
		return m.sync(t.Context(), state, now.Add(after), revision, list, t.Logf)
	}
	if syncSet(0, 0) || syncSet(time.Second, 0) || reads != 1 || len(state.OK[1]) != 1 {
		t.Fatal("a failed read must preserve timers and back off")
	}
	if !syncSet(6*time.Second, 0) || len(state.OK[1]) != 0 || !state.OK[0][kept].Equal(s.OK[0][kept]) {
		t.Fatal("failed to reconcile the saved state or changed a live TTL")
	}
	if !syncSet(7*time.Second, 0) || reads != 2 {
		t.Fatal("unnecessary ipset scan")
	}
	if !syncSet(8*time.Second, 1) || len(state.OK[0]) != 0 {
		t.Fatal("empty replacement set was ignored")
	}
	state.Test[0][missing] = now.Add(time.Minute)
	m = adaptiveMembership{} // off, on again, possibly by a separate CLI
	if !syncSet(9*time.Second, 1) || len(state.Test[0]) != 0 {
		t.Fatal("stale probation after off/on")
	}
}

func TestAdaptiveBatchFailedAddLeavesFlowAlone(t *testing.T) {
	const bad, good = "198.51.100.3", "198.51.100.4"
	state := classifier.NewState()
	var actions []classifier.Action
	for _, ip := range []string{bad, good} {
		state.Test[0][ip] = time.Now().Add(time.Minute)
		actions = append(actions, classifier.Action{Kind: classifier.ActionAddIP, IP: ip, Tier: classifier.TierProbation},
			classifier.Action{Kind: classifier.ActionDeleteConntrack, Flow: classifier.Flow{Dst: ip}})
	}
	t.Cleanup(func() { adaptiveroute.ForgetNote(good) })
	var dropped []string
	applyRouteBatch(t.Context(), state, actions, t.Logf,
		func(_ context.Context, _, ip string, _ time.Duration) error {
			if ip == bad {
				return errors.New("set full")
			}
			return nil
		},
		func(_ context.Context, _, _, dst string, _, _ uint) { dropped = append(dropped, dst) })
	if len(dropped) != 1 || dropped[0] != good || len(state.Test[0]) != 1 || state.Test[0][good].IsZero() {
		t.Fatalf("flows dropped %v, state %v", dropped, state.Test[0])
	}
}
