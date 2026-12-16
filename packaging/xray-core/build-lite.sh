#!/bin/sh
# Cuts the pinned Xray-core down to its "lite" flavor and builds it.
#
#   build-lite.sh prepare <xray-core-checkout> <tag>
#       apply our AmneziaWG patch (as the regular core build does), regenerate
#       its protobuf, then cut the tree down with cmd/xray-slim and tidy imports
#   build-lite.sh build <xray-core-checkout> <goarch> <out-binary>
#       build the prepared tree the way the regular core is built (CGO off,
#       -trimpath, -s -w), marking the `xray version` banner "lite-<commit>"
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

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH= cd -- "$here/../.." && pwd)

# core.build is what `xray version` prints after the codename. internal/xraycore
# tells a lite core from a full one by this prefix (a test keeps the two in sync).
LITE_PREFIX="lite-"

prepare() {
	xray=$(CDPATH= cd -- "$1" && pwd)
	tag=$2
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
	(cd "$repo" && go run ./cmd/xray-slim -src "$xray" -touched "$xray/.xray-slim-touched")
	# shellcheck disable=SC2046
	goimports -w $(cat .xray-slim-touched)
	# shellcheck disable=SC2046
	bad=$(gofmt -l $(cat .xray-slim-touched))
	[ -z "$bad" ] || die "gofmt found issues after goimports: $bad"
	rm -f .xray-slim-touched
	echo "prepared the lite tree for $tag"
}

build() {
	xray=$(CDPATH= cd -- "$1" && pwd)
	goarch=$2
	out=$3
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
		go build -ldflags "-s -w -buildid= -X github.com/xtls/xray-core/core.build=${LITE_PREFIX}${rev}" -o "$out" ./main
	ls -l "$out"
}

case ${1:-} in
prepare)
	[ $# -eq 3 ] || die "usage: $0 prepare <xray-core-checkout> <tag>"
	prepare "$2" "$3"
	;;
build)
	[ $# -eq 4 ] || die "usage: $0 build <xray-core-checkout> <goarch> <out-binary>"
	build "$2" "$3" "$4"
	;;
*)
	die "usage: $0 prepare <xray-core-checkout> <tag> | build <xray-core-checkout> <goarch> <out-binary>"
	;;
esac
