#!/bin/sh
# Cuts the pinned Xray-core down to one of its smaller flavors and builds it.
#
#   build-lite.sh prepare <flavor> <xray-core-checkout> <tag>
#       apply our AmneziaWG patch (as the regular core build does), regenerate
#       its protobuf, then cut the tree down with cmd/xray-slim and tidy imports
#   build-lite.sh build <flavor> <xray-core-checkout> <goarch> <out-binary>
#       build the prepared tree the way the regular core is built (CGO off,
#       -trimpath, -s -w), marking the `xray version` banner "<flavor>-<commit>"
#
# <flavor> is "lite" (everything keenetic-xray uses) or "superlite" (VLESS over
# TCP and XHTTP only); see cmd/xray-slim.
#
# Two commands so one prepared checkout can be built for several
# architectures. Needs go, git, gofmt, goimports, protoc and protoc-gen-go on
# PATH. Used by .github/workflows/xray-core-lite.yml and
# xray-core-lite-check.yml; the same commands work locally.
set -eu

die() {
	echo "build-lite.sh: $*" >&2
	exit 1
}

usage() {
	die "usage: $0 prepare lite|superlite <xray-core-checkout> <tag> | build lite|superlite <xray-core-checkout> <goarch> <out-binary>"
}

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH= cd -- "$here/../.." && pwd)

# core.build is what `xray version` prints after the codename. internal/xraycore
# tells the flavors apart by these prefixes (a test keeps the two in sync).
LITE_PREFIX="lite-"
SUPERLITE_PREFIX="superlite-"

# google.golang.org/grpc uses golang.org/x/net/trace without it, and that uses
# text/template (see check_no_templates).
TAGS=grpcnotrace

banner_prefix() {
	case $1 in
	lite) echo "$LITE_PREFIX" ;;
	superlite) echo "$SUPERLITE_PREFIX" ;;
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
	prefix=$(banner_prefix "$1")
	xray=$(CDPATH= cd -- "$2" && pwd)
	goarch=$3
	out=$4
	case $out in
	/* | [A-Za-z]:*) ;; # absolute (a drive letter too, for Git Bash on Windows)
	*) out="$PWD/$out" ;;
	esac

	cd "$xray"
	rev=$(git rev-parse --short=7 HEAD)
	mips=
	if [ "$goarch" = mipsle ]; then
		mips=softfloat
	fi
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOMIPS=$mips GOFLAGS=-trimpath \
		go build -tags "$TAGS" -ldflags "-s -w -buildid= -X github.com/xtls/xray-core/core.build=${prefix}${rev}" -o "$out" ./main
	check_no_templates "$out"
	ls -l "$out"
}

case ${1:-} in
prepare)
	[ $# -eq 4 ] || usage
	banner_prefix "$2" >/dev/null
	prepare "$2" "$3" "$4"
	;;
build)
	[ $# -eq 5 ] || usage
	build "$2" "$3" "$4" "$5"
	;;
*)
	usage
	;;
esac
