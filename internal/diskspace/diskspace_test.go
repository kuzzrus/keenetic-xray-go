package diskspace

import "testing"

func TestFreeBytes_CurrentDir(t *testing.T) {
	free, err := FreeBytes(".")
	if err != nil {
		t.Fatalf("FreeBytes: %v", err)
	}
	if free <= 0 {
		t.Errorf("FreeBytes(.) = %d, want > 0", free)
	}
}

func TestFreeBytes_Tmp(t *testing.T) {
	free, err := FreeBytes(t.TempDir())
	if err != nil {
		t.Fatalf("FreeBytes: %v", err)
	}
	if free <= 0 {
		t.Errorf("FreeBytes(tempdir) = %d, want > 0", free)
	}
}

func TestFreeBytes_NonexistentPath(t *testing.T) {
	if _, err := FreeBytes("/this/path/should/not/exist/hopefully"); err == nil {
		t.Error("expected error for a nonexistent path")
	}
}

// What does not fit is measured twice, the second time with everything written
// out: the answer is still about the same disk.
func TestRoom(t *testing.T) {
	dir := t.TempDir()
	for _, want := range []int64{0, 1 << 62} {
		if free, err := Room(dir, want); err != nil || free <= 0 {
			t.Errorf("Room(%d) = %d, %v", want, free, err)
		}
	}
	if _, err := Room("/this/path/should/not/exist/hopefully", 1); err == nil {
		t.Error("expected error for a nonexistent path")
	}
}

// Only what seems short is worth writing everything out.
func TestRoom_SyncsOnlyWhenShort(t *testing.T) {
	dir := t.TempDir()
	var synced []string
	old := syncFS
	t.Cleanup(func() { syncFS = old })
	syncFS = func(path string) { synced = append(synced, path) }
	if _, err := Room(dir, 0); err != nil || len(synced) != 0 {
		t.Errorf("with room to spare: synced %v (%v)", synced, err)
	}
	if _, err := Room(dir, 1<<62); err != nil || len(synced) != 1 || synced[0] != dir {
		t.Errorf("short of room: synced %v (%v), want %s", synced, err, dir)
	}
}
