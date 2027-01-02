package config

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
)

// legacySettingError marks settings accepted by v0.32.143 that cannot be
// used safely now. Validation for imports, active slots and Xray stays strict.
type legacySettingError struct{ error }

// A profile may move when another is deleted. Match the entire record,
// including credentials and transport settings omitted by ImportKey. Count
// occurrences so an existing record cannot authorize a second copy.
type inactiveProfiles map[[sha256.Size]byte]int

func (keep inactiveProfiles) take(p Profile) bool {
	if len(keep) == 0 {
		return false
	}
	b, err := json.Marshal(p)
	if err != nil {
		return false
	}
	key := sha256.Sum256(b)
	if keep[key] == 0 {
		return false
	}
	keep[key]--
	return true
}

// validateForSave permits an unrelated edit on an upgraded router only
// when every incompatible entry was already inactive in the file we read.
// Reload only on this exceptional path. Save checks the file again under
// its normal write lock, including for a Clone edited by the bot.
func (c *Config) validateForSave(path string) error {
	err := c.Validate()
	var legacy *legacySettingError
	if err == nil || !errors.As(err, &legacy) || !c.loaded.exists || c.loaded.path != absPath(path) {
		return err
	}
	prev, loadErr := Load(path)
	if loadErr != nil {
		return loadErr
	}
	if prev.loaded != c.loaded {
		return ErrChangedMeanwhile
	}
	keep := make(inactiveProfiles)
	for i, p := range prev.Profiles {
		if i == prev.PrimaryIndex || i == prev.BackupIndex || !errors.As(p.Validate(), &legacy) {
			continue
		}
		b, encErr := json.Marshal(p)
		if encErr != nil {
			return encErr
		}
		keep[sha256.Sum256(b)]++
	}
	return c.validate(keep)
}
