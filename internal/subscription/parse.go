package subscription

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/kuzzrus/keenetic-xray-go/internal/config"
)

// Parse splits decoded subscription content into lines and parses each
// vless:// or naive+https:// line into a config.Profile via
// config.ParseProfileURI. Lines using another scheme (vmess://, trojan://,
// ss://, ...) or that fail to parse are skipped and reported as warnings
// rather than aborting the whole refresh -- one malformed or unsupported
// entry in an otherwise-valid list shouldn't lose the rest.
func Parse(decoded []byte) (profiles []config.Profile, warnings []string) {
	profiles, _, warnings = parseEntries(decoded)
	return profiles, warnings
}

// Unusable is a server the list does have, and that cannot be used: the link
// read, the profile did not pass. A slot pinned to it must not be moved to
// another server as if the provider had taken this one away.
type Unusable struct {
	Key    string // config.Profile.ImportKey
	Remark string
	Why    error
}

// parseEntries is Parse, with the servers that were turned down told apart
// from the lines that could not be read at all.
func parseEntries(decoded []byte) (profiles []config.Profile, unusable []Unusable, warnings []string) {
	scanner := bufio.NewScanner(bytes.NewReader(decoded))
	// SUB-01: bufio.Scanner's default 64KB max token size fails closed,
	// not open -- once a line exceeds it, Scan() just returns false as
	// if EOF had been reached, silently discarding every line after it
	// (and, before this fix, nothing even checked Err() afterward, so
	// the truncation was invisible -- a partial subscription looked
	// exactly like a normal, complete one). A vless:// line this long is
	// atypical, but nothing bounds an entry's length on the subscription
	// server's side. Raised to MaxBodyBytes, fetch.go's own cap on the
	// *entire* response body -- safe precisely because no single line
	// can ever legitimately be longer than a response that already
	// passed that check.
	scanner.Buffer(make([]byte, 0, 64*1024), MaxBodyBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		p, err := config.ParseProfileURI(line)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped entry: %v", err))
			continue
		}
		// A link that reads is not yet a server that can be used: a transport
		// Xray has removed, a port that is no port. The list is saved as it is
		// parsed and a config with one such profile is not saved at all, so
		// taking the entry lost every other server of the list along with it,
		// on every refresh. By its name, not by the link: the link has the key.
		if err := p.Validate(); err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped entry %q: %v", p.Remark, err))
			unusable = append(unusable, Unusable{Key: p.ImportKey(), Remark: p.Remark, Why: err})
			continue
		}
		profiles = append(profiles, p)
	}
	if err := scanner.Err(); err != nil {
		warnings = append(warnings, fmt.Sprintf("subscription content truncated: %v (remaining entries may be missing)", err))
	}
	return profiles, unusable, warnings
}
