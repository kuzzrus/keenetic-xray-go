package l7sni

import (
	"bytes"
	"testing"
	"time"
)

func testKey() FlowKey {
	return FlowKey{
		Src: [4]byte{192, 168, 1, 5}, Dst: [4]byte{93, 184, 216, 34},
		SPort: 54321, DPort: 443,
	}
}

func TestReassembler_TwoSegmentClientHello(t *testing.T) {
	rec := buildTLSClientHello("example.com", false)
	first, second := rec[:20], rec[20:]

	r := NewReassembler(time.Minute, 4096)
	key := testKey()
	const startSeq = uint32(1000)

	r.Start(key, startSeq, first, len(rec))
	if !r.Lookup(key) {
		t.Fatal("Lookup after Start: want true")
	}

	full, complete := r.Feed(key, startSeq+uint32(len(first)), second)
	if !complete {
		t.Fatal("Feed with the remaining bytes: want complete=true")
	}
	if !bytes.Equal(full, rec) {
		t.Fatalf("reassembled record does not match the original (%d vs %d bytes)", len(full), len(rec))
	}
	if r.Lookup(key) {
		t.Error("flow should be removed from the table once complete")
	}

	host, ok := ExtractTLSSNI(full)
	if !ok || host != "example.com" {
		t.Fatalf("ExtractTLSSNI(reassembled) = %q, %v, want example.com, true", host, ok)
	}
}

func TestReassembler_ThreeSegments(t *testing.T) {
	rec := buildTLSClientHello("split-three-ways.example", false)
	third := len(rec) / 3
	seg1, seg2, seg3 := rec[:third], rec[third:2*third], rec[2*third:]

	r := NewReassembler(time.Minute, 4096)
	key := testKey()
	const startSeq = uint32(5000)

	r.Start(key, startSeq, seg1, len(rec))
	if _, complete := r.Feed(key, startSeq+uint32(len(seg1)), seg2); complete {
		t.Fatal("Feed after 2 of 3 segments: want complete=false")
	}
	full, complete := r.Feed(key, startSeq+uint32(len(seg1)+len(seg2)), seg3)
	if !complete || !bytes.Equal(full, rec) {
		t.Fatalf("Feed with the final segment: complete=%v, want true and matching bytes", complete)
	}
}

func TestReassembler_OutOfOrderSegmentIsDropped(t *testing.T) {
	rec := buildTLSClientHello("example.com", false)
	first, second := rec[:20], rec[20:]

	r := NewReassembler(time.Minute, 4096)
	key := testKey()
	const startSeq = uint32(1000)

	r.Start(key, startSeq, first, len(rec))
	// Wrong offset -- as if a segment further ahead arrived first.
	if _, complete := r.Feed(key, startSeq+uint32(len(second)), second); complete {
		t.Error("Feed with a segment at the wrong offset: want complete=false, not a corrupted merge")
	}
	// The flow is still there, still waiting for the *correct* next segment.
	if !r.Lookup(key) {
		t.Error("flow should still be waiting after an out-of-order segment was dropped")
	}
}

func TestReassembler_UnknownFlowFeedIsNoop(t *testing.T) {
	r := NewReassembler(time.Minute, 4096)
	if _, complete := r.Feed(testKey(), 0, []byte("x")); complete {
		t.Error("Feed on a flow that was never Start'd: want complete=false")
	}
}

func TestReassembler_StartRefusesOversized(t *testing.T) {
	r := NewReassembler(time.Minute, 100)
	key := testKey()
	r.Start(key, 1000, []byte("short prefix"), 100000) // want > maxSize
	if r.Lookup(key) {
		t.Error("Start with want > maxSize: should not have started buffering")
	}
}

// Any client in the LAN can begin as many hellos as it likes and finish none.
func TestReassembler_HoldsNoMoreThanMaxPending(t *testing.T) {
	r := NewReassembler(time.Minute, 16384)
	flow := func(i int) FlowKey {
		k := testKey()
		k.SPort = uint16(10000 + i)
		return k
	}
	for i := 0; i < 4*maxPending; i++ {
		r.Start(flow(i), 1000, []byte("partial"), 16384)
	}
	if len(r.flows) != maxPending {
		t.Fatalf("%d flows held, want %d", len(r.flows), maxPending)
	}
	if r.Lookup(flow(maxPending)) {
		t.Error("a flow was taken in with the table full")
	}

	// One that is in already may still start over, and the room that a
	// finished one leaves is there for the next.
	rec := buildTLSClientHello("site.example", false)
	r.Start(flow(0), 2000, rec[:20], len(rec))
	if full, complete := r.Feed(flow(0), 2020, rec[20:]); !complete || !bytes.Equal(full, rec) {
		t.Fatalf("a new attempt on a flow that is held: complete=%v", complete)
	}
	r.Start(flow(maxPending), 1000, []byte("partial"), 16384)
	if !r.Lookup(flow(maxPending)) {
		t.Error("no room for a new flow after one was completed")
	}

	r.Expire(time.Now().Add(2 * time.Minute))
	if len(r.flows) != 0 {
		t.Errorf("%d flows left after all of them expired", len(r.flows))
	}
}

func TestReassembler_Drop(t *testing.T) {
	r := NewReassembler(time.Minute, 4096)
	key := testKey()
	r.Start(key, 1000, []byte("partial"), 500)
	r.Drop(key)
	if r.Lookup(key) {
		t.Error("Drop should remove the in-progress flow")
	}
}

func TestReassembler_Expire(t *testing.T) {
	r := NewReassembler(time.Minute, 4096)
	key := testKey()
	t0 := time.Now()

	r.Start(key, 1000, []byte("partial"), 500)
	r.Expire(t0.Add(30 * time.Second)) // younger than maxAge
	if !r.Lookup(key) {
		t.Error("Expire before maxAge elapsed: flow should still be there")
	}

	r.Expire(t0.Add(2 * time.Minute)) // older than maxAge
	if r.Lookup(key) {
		t.Error("Expire after maxAge elapsed: flow should be gone")
	}
}

func TestReassembler_ReplacesPriorIncompleteFlow(t *testing.T) {
	rec := buildTLSClientHello("second-attempt.example", false)
	r := NewReassembler(time.Minute, 4096)
	key := testKey()

	r.Start(key, 1000, []byte("stale first attempt"), 999) // never completed
	r.Start(key, 2000, rec[:20], len(rec))                 // a fresh attempt on the same flow

	full, complete := r.Feed(key, 2000+uint32(20), rec[20:])
	if !complete || !bytes.Equal(full, rec) {
		t.Fatalf("Feed against the replaced attempt: complete=%v, want true with the second record's bytes", complete)
	}
}

// TestReassembler_EmptySegmentDoesNotRefreshLastSeen: a bare ACK (the NFLOG
// filter now lets the 52-byte timestamp ones through) must not count as
// activity on a half-built ClientHello, or such a flow outlives maxAge and
// holds its buffer for as long as ACKs keep arriving. A real segment still
// does.
func TestReassembler_EmptySegmentDoesNotRefreshLastSeen(t *testing.T) {
	rec := buildTLSClientHello("example.com", false)
	r := NewReassembler(time.Minute, 4096)
	key := testKey()
	const startSeq = uint32(1000)
	r.Start(key, startSeq, rec[:20], len(rec))

	old := time.Now().Add(-10 * time.Second)
	setLastSeen := func(ts time.Time) {
		r.mu.Lock()
		r.flows[key].lastSeen = ts
		r.mu.Unlock()
	}
	lastSeen := func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.flows[key].lastSeen
	}
	setLastSeen(old)

	if _, done := r.Feed(key, startSeq+20, nil); done {
		t.Fatal("Feed with an empty segment completed the record")
	}
	if got := lastSeen(); !got.Equal(old) {
		t.Errorf("an empty segment moved lastSeen from %v to %v", old, got)
	}
	if !r.Lookup(key) {
		t.Fatal("an empty segment dropped the flow")
	}

	r.Feed(key, startSeq+20, rec[20:30])
	if got := lastSeen(); !got.After(old) {
		t.Errorf("a real segment left lastSeen at %v, want it refreshed", got)
	}
}
