package botcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// RouterState is what the control server knows of one router: the commands
// that wait for it, what it is working on, and when it was last heard from.
type RouterState struct {
	Pending []Command `json:"pending,omitempty"`
	// Running is the command the router fetched last and has not answered yet,
	// RunningSince when that was. An agent does one thing at a time: until it is
	// done it neither polls nor sends heartbeats (see lastSeen). Its arguments are
	// not kept: they may be secrets, which leave the file once they are fetched.
	Running      *Command  `json:"running,omitempty"`
	RunningSince time.Time `json:"running_since,omitzero"`
	LastPollAt   time.Time `json:"last_poll_at,omitzero"`   // or its last other request: see lastSeen
	LastStatus   string    `json:"last_status,omitempty"`   // rendered snapshot from the agent's heartbeat
	LastStatusAt time.Time `json:"last_status_at,omitzero"` // when that snapshot was received
	Offline      bool      `json:"offline,omitempty"`       // OfflineWatcher has reported it as gone, and not as back yet
	Dials        string    `json:"dials,omitempty"`         // the address it has for this server, host:port

	// results is a small, newest-last, size-bounded history (maxRecentResults) --
	// so a command whose caller is still polling AwaitResult for it can still be
	// found by CommandID even after a *different*, faster-answering command's
	// result has come in (BOT-01). It is not on disk: whoever waits for an answer
	// is a goroutine of this process, and answers are logs and configs.
	results []Result
}

// lastSeen is when the router was last heard from. One that is busy with a
// command is silent, not gone, for as long as the agent lets such a command take.
func (rs *RouterState) lastSeen(now time.Time) time.Time {
	if rs.Running != nil && now.Sub(rs.RunningSince) < commandTimeout(rs.Running.Action, DefaultCommandTimeout)+resultTimeout {
		return now
	}
	return rs.LastPollAt
}

// maxRecentResults bounds RouterState.results -- generous for how many
// commands could plausibly overlap in flight for one router on this
// low-traffic personal control server.
const maxRecentResults = 8

type storeState struct {
	Routers  map[string]*RouterState  `json:"routers"`
	Registry map[string]*RouterRecord `json:"registry,omitempty"`
	// ConfigRoutersSeeded is set once SeedRoutersFromConfig has ever run
	// against this store file -- after that, config.json's routers map
	// is never consulted again, so a router removed from the registry
	// via the bot stays removed across restarts (BOT-03).
	ConfigRoutersSeeded bool `json:"config_routers_seeded,omitempty"`
}

// Store tracks the registered routers and their command queues in a JSON file,
// written anew (write-temp-then-rename) before a change counts as made, so a
// control-server restart can never lose a command that was queued but not yet
// delivered, or leave a truncated file behind if it crashes mid-write.
//
// When a router was last heard from changes with every request of every router.
// That is only noted down, for Flush to write: the file used to be written anew
// for each of them, some 60,000 times a day with three routers.
type Store struct {
	path     string
	restored error // see Restored

	mu       sync.Mutex
	state    storeState
	dirty    bool          // the state is ahead of the file
	copyDue  bool          // the registry is ahead of its second copy
	answered chan struct{} // closed, and replaced, with every result; nil until somebody waits
}

const (
	// registryCopy is what the name of the second copy of the registry adds to
	// the path of the store.
	registryCopy = ".registry"
	// damagedStore is the same for a store file that could not be read.
	damagedStore = ".damaged"
)

var commandSeq uint64

func newCommandID() string {
	n := atomic.AddUint64(&commandSeq, 1)
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), n)
}

// LoadStore reads path if it exists, or returns an empty Store bound to
// path (so later mutations persist there) if it doesn't -- a missing
// queue file is the ordinary state for a fresh control-server, not an
// error. Pass an empty path to get a Store that never persists, e.g. in
// tests.
//
// If path cannot be read, the routers come from the second copy of the registry
// (see Restored): without it every one of them would have to be configured again,
// by hand and on the spot, for the bot to reach it.
func LoadStore(path string) (*Store, error) {
	s := &Store{path: path, state: newStoreState()}
	if path == "" {
		return s, nil
	}
	state, err := readStoreState(path)
	if err == nil {
		s.state = state
		s.copyDue = true // a version that writes none may have run in between
		return s, nil
	}
	missing := errors.Is(err, fs.ErrNotExist)
	state, copyErr := readStoreState(path + registryCopy)
	switch {
	case missing && errors.Is(copyErr, fs.ErrNotExist):
		return s, nil
	case copyErr != nil:
		return nil, err
	}
	s.state, s.restored = state, err
	if !missing {
		_ = os.Rename(path, path+damagedStore) // for whoever wants to know what became of it
	}
	return s, nil
}

func readStoreState(path string) (storeState, error) {
	state := newStoreState()
	data, err := os.ReadFile(path)
	if err != nil {
		return state, fmt.Errorf("reading %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("parsing %s: %w", path, err)
	}
	if state.Routers == nil {
		state.Routers = make(map[string]*RouterState)
	}
	if state.Registry == nil {
		state.Registry = make(map[string]*RouterRecord)
	}
	return state, nil
}

func newStoreState() storeState {
	return storeState{
		Routers:  make(map[string]*RouterState),
		Registry: make(map[string]*RouterRecord),
	}
}

// Restored is what was wrong with the store file, if the routers had to be taken
// from the second copy of the registry, or nil. Commands that were waiting in the
// file are lost then.
func (s *Store) Restored() error { return s.restored }

// Enqueue appends a command to routerID's pending queue and returns the
// command's assigned ID. The router must be registered: a button may be older than
// the removal of its router, and what it queued would run when one of that name is
// added again.
func (s *Store) Enqueue(routerID, action string, args []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enqueueLocked(routerID, action, args)
}

// EnqueueOnce is Enqueue for a command without arguments that is no use twice in a
// row: if one is still waiting for the router, it returns that one's ID. A router
// that has been away would else come back to as many updates as it has missed.
func (s *Store) EnqueueOnce(routerID, action string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs, ok := s.state.Routers[routerID]; ok {
		for _, cmd := range rs.Pending {
			if cmd.Action == action && len(cmd.Args) == 0 {
				return cmd.ID, nil
			}
		}
	}
	return s.enqueueLocked(routerID, action, nil)
}

// Queued reports whether commandID is still waiting for routerID to fetch it.
func (s *Store) Queued(routerID, commandID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.state.Routers[routerID]
	return ok && slices.ContainsFunc(rs.Pending, func(cmd Command) bool { return cmd.ID == commandID })
}

// Withdraw takes a command back that routerID has not fetched yet. It is not worth an
// error: at worst the router answers a question that nobody asks any more.
func (s *Store) Withdraw(routerID, commandID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs, ok := s.state.Routers[routerID]; ok {
		rs.Pending = slices.DeleteFunc(slices.Clone(rs.Pending), func(cmd Command) bool { return cmd.ID == commandID })
		s.dirty = true
	}
}

// enqueueLocked is Enqueue; caller must hold s.mu.
func (s *Store) enqueueLocked(routerID, action string, args []string) (string, error) {
	if _, ok := s.state.Registry[routerID]; !ok {
		return "", fmt.Errorf("роутера %s нет в списке", routerID)
	}
	cmd := Command{ID: newCommandID(), Action: action, Args: args, Queued: time.Now()}
	rs := s.routerLocked(routerID)
	prevPending := rs.Pending
	rs.Pending = append(slices.Clip(rs.Pending), cmd)
	if err := s.saveLocked(); err != nil {
		rs.Pending = prevPending // whoever queued it is told that it is not
		return "", err
	}
	return cmd.ID, nil
}

// Dequeue pops and returns routerID's next pending command, or nil if
// there isn't one. Called from the /agent/poll handler.
func (s *Store) Dequeue(routerID string) (*Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rs := s.routerLocked(routerID)
	rs.LastPollAt = time.Now()
	s.dirty = true
	if rs.Running != nil {
		// It would have delivered the answer first, had it still got one (pollOnce).
		s.recordLocked(rs, Result{CommandID: rs.Running.ID, Completed: rs.LastPollAt, lost: true,
			Err: "роутер взял команду, но чем она кончилась, не сообщил: пропала связь, или на нём перезапустилась программа"})
	}
	if len(rs.Pending) == 0 {
		return nil, nil
	}
	cmd := rs.Pending[0]
	// Pop only provisionally -- if the removal doesn't durably save, the
	// command must still be queued for the next poll to retry, not
	// vanish from both memory and disk at once (BOT-01: this used to pop
	// first and return the save error after, leaving the command
	// nowhere -- worse than just "not yet delivered").
	prevPending := rs.Pending
	rs.Pending = rs.Pending[1:]
	rs.Running, rs.RunningSince = &Command{ID: cmd.ID, Action: cmd.Action, Queued: cmd.Queued}, rs.LastPollAt
	if err := s.saveLocked(); err != nil {
		rs.Pending, rs.Running = prevPending, nil
		return nil, err
	}
	return &cmd, nil
}

// NoteDials notes down by which address routerID has reached the server. Not all of
// them need to have the same one.
func (s *Store) NoteDials(routerID, address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs := s.routerLocked(routerID); rs.Dials != address && len(address) <= 262 { // a name, a colon and a port
		rs.Dials = address
		s.dirty = true
	}
}

// SetStatus stores the rendered status snapshot from a router's
// heartbeat. Called from the /agent/heartbeat handler.
func (s *Store) SetStatus(routerID, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.routerLocked(routerID)
	rs.LastStatus = status
	rs.LastStatusAt = time.Now()
	rs.LastPollAt = rs.LastStatusAt
	s.dirty = true
}

// RecordResult adds result to the bounded history that ResultFor searches.
// Called from the /agent/result handler.
func (s *Store) RecordResult(routerID string, result Result) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rs := s.routerLocked(routerID)
	rs.LastPollAt = time.Now()
	s.dirty = true
	s.recordLocked(rs, result)
}

// recordLocked is what RecordResult does with the result. Caller must hold s.mu.
func (s *Store) recordLocked(rs *RouterState, result Result) {
	rs.results = append(rs.results, result)
	if len(rs.results) > maxRecentResults {
		rs.results = slices.Clone(rs.results[len(rs.results)-maxRecentResults:])
	}
	if rs.Running != nil && rs.Running.ID == result.CommandID {
		rs.Running = nil
	}
	if s.answered != nil {
		close(s.answered)
		s.answered = nil
	}
}

// LastResult returns routerID's most recently recorded result, or nil if
// none has been recorded yet.
func (s *Store) LastResult(routerID string) *Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.state.Routers[routerID]
	if !ok || len(rs.results) == 0 {
		return nil
	}
	r := rs.results[len(rs.results)-1]
	return &r
}

// ResultFor returns the recorded result for commandID if it's still
// within routerID's recent-results window, or nil. Unlike LastResult,
// this finds an earlier command's result even after a later command's
// has also been recorded -- see RouterState.results.
func (s *Store) ResultFor(routerID, commandID string) *Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resultLocked(routerID, commandID)
}

// resultLocked is ResultFor; caller must hold s.mu.
func (s *Store) resultLocked(routerID, commandID string) *Result {
	rs, ok := s.state.Routers[routerID]
	if !ok {
		return nil
	}
	for i := len(rs.results) - 1; i >= 0; i-- {
		if rs.results[i].CommandID == commandID {
			r := rs.results[i]
			return &r
		}
	}
	return nil
}

// LastPollAt returns when routerID was last heard from (see lastSeen), or the
// zero time if it never has been.
func (s *Store) LastPollAt(routerID string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs, ok := s.state.Routers[routerID]; ok {
		return rs.lastSeen(time.Now())
	}
	return time.Time{}
}

// offlineChanges returns the registered routers that have gone silent for threshold
// or been heard from again since the last call, sorted, and notes it down. One that
// has never connected is neither. The server is listening since started: a router
// that was there before gets the threshold from then on.
func (s *Store) offlineChanges(now, started time.Time, threshold time.Duration) (gone, back []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range slices.Sorted(maps.Keys(s.state.Registry)) {
		rs := s.state.Routers[id]
		if rs == nil || rs.LastPollAt.IsZero() {
			continue
		}
		last := rs.lastSeen(now)
		if !rs.Offline && last.Before(started) {
			last = started
		}
		switch offline := now.Sub(last) >= threshold; {
		case offline == rs.Offline:
			continue
		case offline:
			gone = append(gone, id)
		default:
			back = append(back, id)
		}
		rs.Offline = !rs.Offline
		s.dirty = true
	}
	return gone, back
}

// PendingCount returns how many commands are queued but not yet
// delivered for routerID.
func (s *Store) PendingCount(routerID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.state.Routers[routerID]
	if !ok {
		return 0
	}
	return len(rs.Pending)
}

// RouterIDs returns the IDs of every router the store has state for
// (enqueued a command for, or received a poll/result from), sorted.
func (s *Store) RouterIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.state.Routers))
	for id := range s.state.Routers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// AwaitResult waits for routerID to record a result matching commandID, up
// to timeout. It returns (nil, false) on timeout or context cancellation.
// Used by the Telegram bot so an online router's reply feels synchronous
// even though the wire protocol underneath is poll-based.
func (s *Store) AwaitResult(ctx context.Context, routerID, commandID string, timeout time.Duration) (*Result, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		r, next := s.resultOrNext(routerID, commandID)
		if r != nil {
			return r, true
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-timer.C:
			return nil, false
		case <-next:
		}
	}
}

// resultOrNext is ResultFor, and a channel that is closed with the next result of
// any router.
func (s *Store) resultOrNext(routerID, commandID string) (*Result, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.answered == nil {
		s.answered = make(chan struct{})
	}
	return s.resultLocked(routerID, commandID), s.answered
}

// KeepFlushed writes what has been noted down to disk at every interval until ctx
// is done.
func (s *Store) KeepFlushed(ctx context.Context, interval time.Duration, logf func(format string, v ...any)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.Flush(); err != nil {
				logf("saving the queue store: %v", err)
			}
		}
	}
}

// Flush writes what the files on disk do not have yet: the state, and the second
// copy of the registry -- without the queues, for commands of who knows when must
// not come back with it.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirty {
		if err := s.saveLocked(); err != nil {
			return err
		}
	}
	if !s.copyDue || s.path == "" {
		return nil
	}
	err := writeStoreState(s.path+registryCopy, storeState{
		Registry:            s.state.Registry,
		ConfigRoutersSeeded: s.state.ConfigRoutersSeeded,
	})
	s.copyDue = err != nil
	return err
}

// routerLocked returns routerID's state, creating it if necessary. Caller
// must hold s.mu.
func (s *Store) routerLocked(routerID string) *RouterState {
	rs, ok := s.state.Routers[routerID]
	if !ok {
		rs = &RouterState{}
		s.state.Routers[routerID] = rs
	}
	return rs
}

// saveLocked writes the state to s.path. Caller must hold s.mu.
func (s *Store) saveLocked() error {
	if s.path != "" {
		if err := writeStoreState(s.path, s.state); err != nil {
			return err
		}
	}
	s.dirty = false
	return nil
}

// saveRegistryLocked is saveLocked for a change of the registry. Caller must hold
// s.mu.
func (s *Store) saveRegistryLocked() error {
	s.copyDue = true
	return s.saveLocked()
}

// writeStoreState writes state to path via write-temp-then-rename.
func writeStoreState(path string, state storeState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding queue store: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating queue directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".queue-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing temp file: %w", err)
	}
	// Else a power cut soon after the rename may leave an empty file under the new name.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("renaming temp file into place: %w", err)
	}
	return nil
}
