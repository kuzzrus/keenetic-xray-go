package iptables

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWaitAndFallback(t *testing.T) {
	var calls []string
	out, err := invoke(t.Context(), []string{"-S", "FORWARD"}, func(args []string) (string, int, error) {
		calls = append(calls, strings.Join(args, " "))
		switch len(calls) {
		case 1:
			return "", 2, errors.New("unknown option -w")
		case 2:
			return "", 4, errors.New("xtables lock busy")
		}
		return "-P FORWARD DROP", 0, nil
	})
	if err != nil || out != "-P FORWARD DROP" || strings.Join(calls, ",") != "-w -S FORWARD,-S FORWARD,-S FORWARD" {
		t.Fatalf("calls %v, output %q, err %v", calls, out, err)
	}
}

func TestWaitRespectsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	_, err := invoke(ctx, nil, func([]string) (string, int, error) {
		calls++
		cancel()
		return "", 4, errors.New("xtables lock busy")
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("calls %d, err %v", calls, err)
	}
}
