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
		{4000, 1999, true, "under half: a part of the list"},
		{4000, 1998, true, "another part of it"},
		{4000, 1998, false, "the same again: that is the list now"},
		{4000, 12, true, "and the guard starts over"},
		{4000, 3900, false, "the list is back"},
		{4000, 12, true, "so the same size later is a new accident"},
	} {
		if got := g.refuses(c.prev, c.now); got != c.refused {
			t.Errorf("step %d, %d -> %d (%s): refused = %v, want %v", i, c.prev, c.now, c.why, got, c.refused)
		}
	}
}
