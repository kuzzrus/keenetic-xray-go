#!/bin/sh
# Keeps a 32 MB block of zeros that nobody uses out of the programs we build.
#
#   go-overlay.sh make <empty-dir>    write an overlay for the Go in use into the
#                                     directory and print the path to give to
#                                     `go build -overlay`
#   go-overlay.sh check <binary>...   fail if a program still has such a block
#
# Go 1.26 gave crypto/internal/fips140/drbg a 32 MiB array, a scratch buffer of
# the FIPS 140-3 entropy source. That mode is off, and the comment there says an
# untouched array costs nothing. On a router it costs the start: when a program
# is executed, the kernel (KeeneticOS: 4.9, vm.overcommit_memory=0) sets the
# memory for the array aside in one piece, refuses when less than that is free,
# and kills the program with SIGSEGV before its first instruction. A Viva with
# 128 MB of RAM could run no core at all and our own program only sometimes
# (2026-12-27). UPX adds the rest of the program to the same piece.
#
# The overlay is the toolchain's own file with the array allocated on first use
# instead. If a later Go has other code there, the overlay is empty, and `check`
# tells whether anything is left to do.
set -eu

die() {
	echo "go-overlay.sh: $*" >&2
	exit 1
}

# More than that is no accident. Our program and the cores have less than 0.4 MB.
MAX_ZEROED=$((8 << 20))

make_overlay() {
	mkdir -p "$1"
	dir=$(CDPATH= cd -- "$1" && pwd)
	# Forward slashes, for the JSON as well as for Git Bash on Windows.
	goroot=$(go env GOROOT | tr '\\' '/')
	command -v cygpath >/dev/null 2>&1 && dir=$(cygpath -m "$dir")
	case $goroot in
	"$(go env GOMODCACHE | tr '\\' '/')"/*) die "$(go env GOVERSION) is a toolchain that go downloaded by itself, and -overlay does not reach into those: install this version and put it first on PATH" ;;
	esac
	file=src/crypto/internal/fips140/drbg/entropy_fips140.go
	json=$dir/overlay.json
	if [ -f "$goroot/$file" ] && grep -q '^var memory entropy\.ScratchBuffer$' "$goroot/$file"; then
		sed -e '/^var memory entropy\.ScratchBuffer$/d' \
			-e 's/^func getEntropy() .*{$/&\
	memory := new(entropy.ScratchBuffer)/' \
			-e 's/entropy\.Seed(&memory)/entropy.Seed(memory)/' \
			"$goroot/$file" >"$dir/entropy_fips140.go"
		printf '{"Replace": {"%s": "%s"}}\n' "$goroot/$file" "$dir/entropy_fips140.go" >"$json"
	else
		echo "go-overlay.sh: $(go env GOVERSION) has no such array where Go 1.26 had it" >&2
		echo '{"Replace": {}}' >"$json"
	fi
	echo "$json"
}

# zeroed <binary>: the bytes that its segments take in memory beyond the file
zeroed() {
	sum=0
	for n in $(LC_ALL=C readelf -lW "$1" | awk '$1 == "LOAD" { print $6 "-" $5 }'); do
		sum=$((sum + ($n))) # n is a subtraction: dash needs the $
	done
	echo "$sum"
}

check() {
	if ! command -v readelf >/dev/null 2>&1; then
		[ -z "${CI:-}" ] || die "check needs readelf"
		echo "go-overlay.sh: no readelf here, not checked: $*" >&2
		return
	fi
	for bin in "$@"; do
		[ -s "$bin" ] || die "no such program: $bin"
		n=$(zeroed "$bin")
		echo "$bin: $((n >> 10)) kB of zeroed memory"
		[ "$n" -gt 0 ] || die "$bin: could not read its segments"
		[ "$n" -le "$MAX_ZEROED" ] || die "$bin asks for $((n >> 20)) MB of zeroed memory before it runs: a router with little RAM free kills it (go build without -s -w, then go tool nm -size -sort size, shows what it is)"
	done
}

case ${1:-} in
make)
	[ $# -eq 2 ] || die "usage: $0 make <empty-dir>"
	make_overlay "$2"
	;;
check)
	[ $# -ge 2 ] || die "usage: $0 check <binary>..."
	shift
	check "$@"
	;;
*)
	die "usage: $0 make <empty-dir> | check <binary>..."
	;;
esac
