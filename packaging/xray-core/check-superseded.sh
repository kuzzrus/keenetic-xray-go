#!/bin/sh
# Stops a core from being published over a build that internal/xraycore does not
# list as superseded. A router that has the tag and the flavor already does not
# fetch its core again, so what the new build repairs would never get there.
#
#   check-superseded.sh <release tag> <directory with the new *.provenance.txt>
#
# Wants GITHUB_REPOSITORY and a gh that may read the release.
set -eu

tag=$1
new=$2
list=$(CDPATH= cd -- "$(dirname -- "$0")/../../internal/xraycore" && pwd)/superseded.go
[ -f "$list" ]

failed=0
fail() {
	echo "::error::$tag: $*"
	failed=1
}

# Of both forms of a build, packed and not: a router may have either.
sums() {
	sed -n 's/^sha256 [a-z]*: *\([0-9a-f]\{64\}\)$/\1/p' "$1"
}

case $tag in
xray-core-awg-dev/*) exit 0 ;; # for tests by hand, no router fetches from there
esac

if ! there=$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name' 2>&1); then
	[ "$there" = "release not found" ] && exit 0
	fail "$there"
	exit 1
fi

old=$(mktemp -d)
trap 'rm -rf "$old"' EXIT
for f in "$new"/*.provenance.txt; do
	name=${f##*/}
	[ -f "$f" ] && [ -n "$(sums "$f")" ] || fail "no checksums of the new build in $f"
	printf '%s\n' "$there" | grep -qxF -- "$name" || continue # nothing to publish over
	gh release download "$tag" --repo "$GITHUB_REPOSITORY" --pattern "$name" --dir "$old"
	[ -n "$(sums "$old/$name")" ] || fail "no checksums in the $name that is there now"
	for sum in $(sums "$old/$name"); do
		grep -qF "$sum" "$f" && continue # the same build once more
		grep -qF "$sum" "$list" ||
			fail "the build there now, $sum (${name%.provenance.txt}), is not in internal/xraycore/superseded.go: the routers that have it would keep it"
	done
	for sum in $(sums "$f"); do
		! grep -qF "$sum" "$list" ||
			fail "the new build, $sum (${name%.provenance.txt}), is in internal/xraycore/superseded.go: every update would fetch it again"
	done
done
exit "$failed"
