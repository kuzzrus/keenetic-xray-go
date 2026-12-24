package main

import "strings"

// The plans: what the cut-down flavors of Xray-core drop. They are written
// against the source layout of the tag named in planTag and are the ONLY thing
// that knows that layout. When a newer upstream tag moves something, applyPlan
// reports every needle that no longer matches (and the build or the
// generated-config check after it breaks loudly otherwise) -- adapting these
// tables is the same chore as re-deriving the AmneziaWG patch for a new tag.
//
// Two flavors: lite (lite.go) keeps everything our own config generator can
// emit; superlite (superlite.go) is the lite plan plus cuts that DO take
// features away.
//
// Since v26.12.22 nothing registers itself from an init() any more: core/ holds
// a table of the proxies (creators.go), one of the transports (transports.go)
// and builds the apps by hand (xray.go). A cut is therefore an entry taken out
// of those three files plus its half in infra/conf.

const planTag = "v26.12.22"

const xrayModule = "github.com/xtls/xray-core/"

// flavors maps the -flavor argument to its plan. The names are the ones
// internal/xraycore and packaging/xray-core/build-lite.sh use.
var flavors = map[string][]step{
	"lite":      litePlan,
	"superlite": append(append([]step{}, litePlan...), superliteCuts...),
}

// fileWrite replaces (or creates) a file with fixed content.
type fileWrite struct {
	File    string
	Content string
}

// filePrune applies pruneOps to one file.
type filePrune struct {
	File string
	Ops  pruneOps
}

// step is one themed cut. Within a step, files are pruned first, then
// removed, then written.
type step struct {
	Name   string
	Why    string
	Prune  []filePrune
	Remove []string
	Write  []fileWrite
}

func imp(paths ...string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = xrayModule + p
	}
	return out
}

// appFields expands "X" into the Config field plus the two if-statements that
// copy/build it (Override and Build in infra/conf/xray.go).
func appFields(names ...string) pruneOps {
	var o pruneOps
	for _, n := range names {
		o.Field = append(o.Field, n)
		o.If = append(o.If, "o."+n+" != nil", "c."+n+" != nil")
	}
	return o
}

// creatorKeys spells the keys of the proxy tables in core/creators.go, which
// are looked up by the protobuf name of a config type.
func creatorKeys(types ...string) []string {
	out := make([]string, len(types))
	for i, t := range types {
		out[i] = "serial.GetMessageType((*" + t + ")(nil))"
	}
	return out
}

// listenStub replaces the server half (hub.go) of a transport: the one function
// core/transports.go names, refusing.
func listenStub(pkg, fn string) string {
	return strings.NewReplacer("PKG", pkg, "FUNC", fn).Replace(`package PKG

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// FUNC of a cut-down build, which is a client only.
func FUNC(context.Context, net.Address, net.Port, *internet.MemoryStreamConfig, internet.ConnHandler) (internet.Listener, error) {
	return nil, errors.New("this build is a client only: no PKG inbounds")
}
`)
}
