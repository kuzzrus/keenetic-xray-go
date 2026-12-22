package xraycore

import "fmt"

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
		return &ConfigRefusedError{Core: name, Err: err}
	}
	return nil
}
