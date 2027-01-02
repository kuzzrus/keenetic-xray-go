package addons

import "github.com/kuzzrus/keenetic-xray-go/internal/keenetic"

// Router DNS calls are replaceable in tests.
var (
	setLocalNameServer    = keenetic.SetLocalNameServer    // func(ctx, ip string, port int, on bool) error
	localNameServerActive = keenetic.LocalNameServerActive // func(ctx, ip string, port int) (bool, error)
	keeneticLANIP         = keenetic.LANIP                 // func(ctx, override string) (string, error)
	keeneticAvailable     = keenetic.Available             // func() bool
)
