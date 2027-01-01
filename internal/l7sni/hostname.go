package l7sni

import "strings"

// maxHostnameLen is the longest a DNS name can be in presentation form
// (RFC 1035: 255 octets on the wire, 253 as text without the root dot).
const maxHostnameLen = 253

// NormalizeHostname lowercases a name taken off the wire, drops one
// trailing dot and reports whether what is left is usable as a hostname:
// 1..253 bytes of [a-z0-9._-]. Anything else -- a stray byte, an IPv6
// literal in a Host header, a name cut off mid-way -- is rejected rather
// than repaired, because the name goes into log lines, the bot and a
// suffix match against the operator's route lists: a truncated "chat"
// where "chatgpt.com" was meant would match the wrong list, and a name
// carrying a newline or a terminal escape would be written into the log
// verbatim (the SNI and the Host header are chosen by whoever sends the
// packet, not by us).
//
// Same rule HydraRoute Neo applies to every name its L7 channel extracts
// (host_copy); the character set is its, the reasoning is spelled out
// here because it is the part that matters for a log that people read.
func NormalizeHostname(s string) (string, bool) {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > maxHostnameLen {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return "", false
		}
	}
	// Labels are separated by single dots: no leading dot, no empty label.
	// ".." would otherwise survive the trailing-dot trim as ".", and
	// "a..b" is no name either. Nor is "a..": the trim takes one dot, and
	// what is left, "a.", is a name that matches no list and that the same
	// function would turn into another one if asked again (found by
	// FuzzParseClientHello).
	if s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return "", false
	}
	return s, true
}
