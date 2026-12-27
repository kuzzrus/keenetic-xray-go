package classifier

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveLoadState_Roundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Now()

	s := NewState()
	s.Test[0].add("1.1.1.1", now, time.Hour)
	s.OK[1].add("2.2.2.2", now, time.Hour)
	s.Cooldown[0].add("3.3.3.3", now, time.Hour)
	s.Watch[0].add("4.4.4.4", now, time.Hour)     // deliberately not persisted
	s.Blocks[0].add("5.6.7.0/24", now, time.Hour) // deliberately not persisted -- rederived from OK

	if err := SaveState(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Test[0].has("1.1.1.1", now) {
		t.Error("test entry did not survive the roundtrip")
	}
	if !loaded.OK[1].has("2.2.2.2", now) {
		t.Error("ok entry did not survive the roundtrip")
	}
	if !loaded.Cooldown[0].has("3.3.3.3", now) {
		t.Error("cooldown entry did not survive the roundtrip")
	}
	if loaded.Watch[0].has("4.4.4.4", now) {
		t.Error("watch state should not be persisted")
	}
	if loaded.Blocks[0].has("5.6.7.0/24", now) {
		t.Error("blocks state should not be persisted")
	}
}

func TestLoadState_DropsExpiredEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	past := time.Now().Add(-time.Hour)

	s := NewState()
	s.OK[0].add("1.1.1.1", past, time.Second) // already expired by the time we save it
	if err := SaveState(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.OK[0].has("1.1.1.1", time.Now()) {
		t.Error("an already-expired entry should not survive a load")
	}
}

// Nobody remembers after a restart why an address was put on probation, so an
// answer alone does not confirm it.
func TestLoadState_ProbationIsInDoubt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := newJudgeSim(t)
	s.probation(blockedDst)
	if err := SaveState(path, s.state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	s.state = loaded
	s.wantTier(blockedDst, TierProbation)
	for i := uint64(0); i < 3; i++ {
		s.wantNothing(s.tick(answeredFlow(3+i)), "it may be the end of an outage")
	}
	s.wantTier(blockedDst, TierProbation)
	s.now = s.now.Add(s.cfg.TestTTL)
	if s.tick(); len(s.lapsed) != 1 || !s.lapsed[0].InDoubt {
		t.Errorf("lapsed = %+v, want the probation, answered but in doubt", s.lapsed)
	}
}

// A file from before stateVersion holds addresses confirmed by nothing more
// than a handshake with our own xray.
func TestLoadState_OldVersionIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := `{"Test":[{},{}],"OK":[{"1.1.1.1":"2099-01-01T00:00:00Z"},{}],"Cooldown":[{},{}]}`
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if state, err := LoadState(path); !errors.Is(err, ErrOldState) || state != nil {
		t.Fatalf("LoadState = %v, %v, want ErrOldState", state, err)
	}

	// Going back to an older version must work too: it knows nothing of the
	// version and reads the same three sets.
	s := NewState()
	s.OK[0].add("2.2.2.2", time.Now(), time.Hour)
	if err := SaveState(path, s); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v0132 struct{ Test, OK, Cooldown [2]map[string]time.Time }
	if err := json.Unmarshal(data, &v0132); err != nil || v0132.OK[0]["2.2.2.2"].IsZero() {
		t.Errorf("an older version would read %+v, %v", v0132, err)
	}
}

func TestLoadState_MissingFileIsEmptyNotError(t *testing.T) {
	loaded, err := LoadState(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("missing state file should not be an error, got %v", err)
	}
	if loaded.OK[0].has("anything", time.Now()) {
		t.Error("expected an empty state")
	}
}
