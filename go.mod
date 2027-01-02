module github.com/kuzzrus/keenetic-xray-go

go 1.26.0

// Go >= 1.24 opens MPTCP listeners by default on Linux. The root exploit for
// the Linux kernel IPv4 TCP use-after-free (CVE-2026-98432, golang/go#82717)
// targets them, and nothing here needs MPTCP -- see
// cmd/keenetic-xray-control-server/mptcp_test.go.
godebug multipathtcp=0

require (
	github.com/modelcontextprotocol/go-sdk v1.9.1
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
)

require (
	github.com/google/jsonschema-go v0.4.3 // indirect
	github.com/segmentio/asm v1.1.3 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/oauth2 v0.35.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.15.0 // indirect
)
