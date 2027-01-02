package xraycore

import (
	"errors"
	"fmt"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/updatecheck"
)

// ErrCheckInconclusive stops replacement without labelling the requested
// build incompatible. A later retry with the same build may succeed.
var ErrCheckInconclusive = errors.New("could not verify xray-core compatibility")

// ConfigRefusedError says a downloaded core runs but refuses the config this
// build of keenetic-xray writes, while the installed core accepts it. Nothing
// was replaced.
type ConfigRefusedError struct {
	Core string // the asset, e.g. "xray-v26.12.22-linux-arm64"
	Err  error  // what the core said
}

func (e *ConfigRefusedError) Error() string {
	return fmt.Sprintf("%s refuses the config this keenetic-xray version writes, so the installed core stays (that core may need a newer keenetic-xray): %v", e.Core, e.Err)
}

func (e *ConfigRefusedError) Unwrap() error { return e.Err }

// checkAccepts asks opts.Accepts about the staged core at path.
func checkAccepts(opts Options, name, path string) error {
	if opts.Accepts == nil {
		return nil
	}
	if err := opts.Accepts(path); err != nil {
		if errors.Is(err, ErrCheckInconclusive) {
			return err
		}
		return &ConfigRefusedError{Core: name, Err: err}
	}
	return nil
}

// OldestCore is the first xray-core that reads the flat outbound settings
// config.GenerateXrayConfig writes.
const OldestCore = "v25.10.15"

// TooOld reports whether the core at bin is known to predate OldestCore, and
// its version. A core that does not run, or whose version line is in a shape we
// don't know, is not called old.
func TooOld(bin string) (version string, old bool) {
	line, err := Version(bin)
	if err != nil {
		return "", false
	}
	return tooOld(line)
}

func tooOld(line string) (version string, old bool) {
	f := strings.Fields(line) // "Xray 25.8.3 (Xray, ...)"
	if len(f) < 2 || !updatecheck.IsVersion(f[1]) {
		return "", false
	}
	return f[1], updatecheck.CompareVersions(f[1], OldestCore) < 0
}
