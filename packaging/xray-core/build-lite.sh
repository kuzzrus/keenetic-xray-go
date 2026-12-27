#!/bin/sh
# Cuts the pinned Xray-core down to one of its smaller flavors and builds it.
#
#   build-lite.sh prepare <flavor> <xray-core-checkout> <tag>
#       apply our AmneziaWG patch (as the regular core build does), regenerate
#       its protobuf, then cut the tree down with cmd/xray-slim and tidy imports
#   build-lite.sh build <flavor> <xray-core-checkout> <goarch> <out-binary>
#       build the prepared tree the way the regular core is built (CGO off,
#       -trimpath, -s -w, ../go-overlay.sh), with the marker below in the
#       `xray version` banner
#   build-lite.sh marker <flavor> <xray-core-checkout>
#       print that marker: "<flavor>-<commit>", with ".<revision>" for superlite
#
# <flavor> is "lite" (everything keenetic-xray uses) or "superlite" (VLESS over
# TCP and XHTTP only); see cmd/xray-slim.
#
# prepare and build are two commands so one prepared checkout can be built for
# several architectures. Needs go, git, gofmt, goimports, protoc, protoc-gen-go
# and, for one of the checks, readelf on PATH. Used by
# .github/workflows/xray-core-lite.yml and xray-core-lite-check.yml; the same
# commands work locally.
set -eu

die() {
	echo "build-lite.sh: $*" >&2
	exit 1
}

usage() {
	die "usage: $0 prepare lite|superlite <xray-core-checkout> <tag> | build lite|superlite <xray-core-checkout> <goarch> <out-binary> | marker lite|superlite <xray-core-checkout>"
}

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH= cd -- "$here/../.." && pwd)

# core.build is what `xray version` prints after the codename. internal/xraycore
# tells the flavors apart by these prefixes (a test keeps the two in sync).
LITE_PREFIX="lite-"
SUPERLITE_PREFIX="superlite-"
# Goes up when superlite changes and the tag is published over, so that a router
# can tell which build of it it has: see xraycore.FirstSuperlite, about the one
# that had no number yet. 2: with the wireguard inbound.
SUPERLITE_REVISION=2

# google.golang.org/grpc uses golang.org/x/net/trace without it, and that uses
# text/template (see check_no_templates).
TAGS=grpcnotrace

marker() { # <flavor> <xray-core-checkout>
	commit=$(git -C "$2" rev-parse --short=7 HEAD) || exit 1
	case $1 in
	lite) echo "$LITE_PREFIX$commit" ;;
	superlite) echo "$SUPERLITE_PREFIX$commit.$SUPERLITE_REVISION" ;;
	*) usage ;;
	esac
}

prepare() {
	flavor=$1
	xray=$(CDPATH= cd -- "$2" && pwd)
	tag=$3
	patch="$here/amneziawg-$tag.patch"
	[ -f "$patch" ] || die "no AmneziaWG patch for $tag at $patch"

	cd "$xray"
	git apply --verbose "$patch"
	protoc --go_out=. --go_opt=paths=source_relative -I. proxy/wireguard/config.proto

	# the same gofmt gate the regular core build applies to what the patch touched
	touched=$(sed -n 's#^diff --git a/\([^ ]*\) .*#\1#p' "$patch" | grep '\.go$' || true)
	# shellcheck disable=SC2086
	bad=$(gofmt -l $touched)
	[ -z "$bad" ] || die "gofmt found issues in the patched files: $bad"

	# goimports needs the dependencies' sources to know their package names
	go mod download
	(cd "$repo" && go run ./cmd/xray-slim -flavor "$flavor" -src "$xray" -touched "$xray/.xray-slim-touched")
	# shellcheck disable=SC2046
	goimports -w $(cat .xray-slim-touched)
	# shellcheck disable=SC2046
	bad=$(gofmt -l $(cat .xray-slim-touched))
	[ -z "$bad" ] || die "gofmt found issues after goimports: $bad"
	rm -f .xray-slim-touched
	echo "prepared the $flavor tree for $tag"
}

# A template calls methods by a name it computes, so once one can run, the linker
# has to keep every exported method of every type in the program: about a fifth of
# the lite core, for the help texts of a command line nobody reads. One reachable
# use brings that back without breaking anything, so the build has to say so.
# (Function names survive -s -w, stack traces need them.)
check_no_templates() {
	if grep -aq 'text/template\.(\*state)' "$1"; then
		die "text/template is in the binary again and costs about a fifth of it: find what uses it (go build without -s -w, then go tool nm) and cut that in cmd/xray-slim"
	fi
}

build() {
	mark=$(marker "$1" "$2")
	xray=$(CDPATH= cd -- "$2" && pwd)
	goarch=$3
	out=$4
	case $out in
	/* | [A-Za-z]:*) ;; # absolute (a drive letter too, for Git Bash on Windows)
	*) out="$PWD/$out" ;;
	esac

	cd "$xray"
	mips=
	if [ "$goarch" = mipsle ]; then
		mips=softfloat
	fi
	overlay=$(sh "$repo/packaging/go-overlay.sh" make "$xray/.go-overlay")
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOMIPS=$mips GOFLAGS=-trimpath \
		go build -overlay "$overlay" -tags "$TAGS" -ldflags "-s -w -buildid= -X github.com/xtls/xray-core/core.build=${mark}" -o "$out" ./main
	check_no_templates "$out"
	sh "$repo/packaging/go-overlay.sh" check "$out"
	ls -l "$out"
}

case ${1:-} in
prepare)
	[ $# -eq 4 ] || usage
	marker "$2" "$3" >/dev/null # refuses an unknown flavor before anything is touched
	prepare "$2" "$3" "$4"
	;;
build)
	[ $# -eq 5 ] || usage
	build "$2" "$3" "$4" "$5"
	;;
marker)
	[ $# -eq 3 ] || usage
	marker "$2" "$3"
	;;
*)
	usage
	;;
esac
