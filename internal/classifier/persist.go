package classifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"time"
)

// stateVersion says what a saved "confirmed" is worth. 2: data came back
// through the tunnel. Files without a version (up to v0.32.132) were written
// when a handshake with our own xray was enough for it -- see ClrJudge.
const stateVersion = 2

// ErrOldState is LoadState's answer to a file from before stateVersion: its
// tiers cannot be trusted, start with an empty State. The caller has to empty
// the redirect set as well, or the addresses in it would stay redirected with
// nothing keeping track of them.
var ErrOldState = errors.New("classifier state was judged by an older version")

// persistedState is State's on-disk shape. Only Test/OK/Cooldown and the known
// names carry over a restart -- Watch is short-lived, SOFT-pass-scoped bookkeeping
// not worth persisting: a missed late-stall confirmation right after a
// restart just means the next SOFT pass starts a fresh watch window,
// costing at most one extra WatchTTL before catching it again. Blocks
// isn't persisted either, for a similar reason: ClrBlockPromote derives
// it fresh from whatever's currently in OK on every pass, so once OK is
// restored a still-qualifying block gets re-promoted on the very first
// post-restart pass -- a redundant (but harmless, ipset "-exist" is
// idempotent) re-add, not a gap.
type persistedState struct {
	Version            int
	Test, OK, Cooldown [2]ttlSet
	Names              map[string]KnownName `json:",omitempty"`
	Unused             map[string]string    `json:",omitempty"` // the site by address, for those in Test that ClrNamed has put there
}

// SaveState writes state's Test/OK/Cooldown sets to path as JSON,
// atomically (temp file + rename, same convention as config.Save) so a
// crash mid-write never leaves a corrupt file.
func SaveState(path string, state *State) error {
	ps := persistedState{Version: stateVersion, Test: state.Test, OK: state.OK, Cooldown: state.Cooldown, Names: state.names, Unused: map[string]string{}}
	for addr := range state.Test[0] {
		if site := state.WaitingFor(addr); site != "" {
			ps.Unused[addr] = site
		}
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil // all quiet, and the file is on a flash memory
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadState reads a previously saved state file into a fresh State.
// Already-expired entries are dropped on load (the file may be old --
// e.g. the router was off a while), same as a live read already treats
// them as absent; this just avoids carrying obviously-dead entries
// forward. A missing file returns an empty State, not an error (first
// run); one from before stateVersion returns ErrOldState.
func LoadState(path string) (*State, error) {
	state := NewState()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return state, nil
		}
		return nil, err
	}
	var ps persistedState
	if err := json.Unmarshal(data, &ps); err != nil {
		return nil, err
	}
	if ps.Version < stateVersion {
		return nil, ErrOldState
	}
	now := time.Now()
	for i := 0; i < 2; i++ {
		copyLive(state.Test[i], ps.Test[i], now)
		copyLive(state.OK[i], ps.OK[i], now)
		copyLive(state.Cooldown[i], ps.Cooldown[i], now)
	}
	for name, k := range ps.Names {
		state.names[name] = k // KnownNames knows how long they are good for
	}
	for addr, site := range ps.Unused {
		if state.Test[0].has(addr, now) {
			state.doubts[addr] = waitingFor(site, now)
		}
	}
	return state, nil
}

func copyLive(dst, src ttlSet, now time.Time) {
	for addr, exp := range src {
		if exp.After(now) {
			dst[addr] = exp
		}
	}
}
