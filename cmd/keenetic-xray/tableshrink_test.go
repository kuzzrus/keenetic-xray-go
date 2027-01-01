package main

import "testing"

func TestShrinkGuard(t *testing.T) {
	var g shrinkGuard
	for i, c := range []struct {
		prev, now int
		refused   bool
		why       string
	}{
		{0, 10, false, "the first table of all"},
		{4000, 4100, false, "it grew"},
		{4000, 3000, false, "lists do lose entries"},
		{4000, 2000, false, "half is still a list"},
		{5, 2, true, "under half of an odd number is under half"},
		{4000, 3900, false, "the list is back"},
		{4000, 1999, true, "under half: a part of the list"},
		{4000, 1999, true, "the same size again says nothing: another part may be as long"},
		{4000, 1987, false, "three refreshes in a row: that is the list now, though it goes on changing"},
		{4000, 12, true, "and the guard starts over"},
		{4000, 12, true, "twice"},
		{4000, 3900, false, "the list is back"},
		{4000, 12, true, "so one that small later is a new accident"},
		{4000, 12, true, "twice"},
		{4000, 12, false, "and taken the third time"},
	} {
		if got := g.refuses(c.prev, c.now); got != c.refused {
			t.Errorf("step %d, %d -> %d (%s): refused = %v, want %v", i, c.prev, c.now, c.why, got, c.refused)
		}
	}
}
