#!/bin/sh
# install.sh -- single entry point for installing keenetic-xray: detects
# this router's opkg architecture and installs the matching .ipk from
# the latest GitHub release. This is the "unified installer, auto-select
# by architecture" front door; all the real installation logic still
# lives in the .ipk itself (opkg dependency resolution, postinst) -- this
# script's only job is picking the right one of the two .ipk files and
# handing it to opkg.
#
# Usage (on the router):
#   curl -fsSL https://raw.githubusercontent.com/kuzzrus/keenetic-xray-go/main/install.sh | sh
# (curl, not wget: some routers' busybox wget can't fetch https:// at all.
#  opkg update && opkg install curl if it's missing.)
# On a fresh install, with no --sub=/--vless=, this drops straight into
# the interactive setup wizard (primary link, backup link, SOCKS/HTTP
# ports, xray core, Proxy0) -- it reads from /dev/tty rather than this
# script's own stdin, so it works even piped through `curl | sh` like the
# command above. Re-running this on an already-configured router (an
# update, including the bot's own "🔁 Обновить агент" button) skips setup
# and keeps the existing config -- unless given --sub=/--vless=, which
# set the router up again from that link.
#
# One-shot -- pass a link and the install configures itself, no follow-up:
#   ... | sh -s -- --sub="https://provider.example/sub/token"
#   ... | sh -s -- --vless="vless://..."
#
# Options:
#   --sub=URL / --vless=LINK / a bare vless:// or http(s):// arg
#       run `keenetic-xray setup` non-interactively with this source
#   --no-proxy0            turn OFF the Keenetic Proxy0 wiring (on by default)
#   --mini                 install the Mini variant (smaller log/history
#                          retention). Default is Full -- the binary and
#                          features are identical either way.
#   --xray-core=vendored   force this project's size-optimised xray-core build
#   --xray-core=entware    force `opkg install xray-core` instead
#   --xray-core-tag=vX.Y.Z opt this router onto a specific vendored core tag:
#                          v26.11.9, the previous default, for an old link
#                          that the current core does not get along with, or a
#                          pre-release. Persisted, so a later self-update keeps
#                          it. "stable" clears it.
#   --lite                 run the lite xray-core build: the same core cut down
#                          to what keenetic-xray uses, about two fifths smaller
#                          (flash and RAM) -- for a router with little of
#                          either. Vendored-only; persisted. Same as
#                          --xray-core-flavor=lite ("full" / "auto" also work).
#   --superlite            run the superlite build: less than half of the full
#                          one, but it only does VLESS over TCP and XHTTP (plain,
#                          TLS, REALITY) and NaiveProxy -- no WebSocket, gRPC,
#                          AmneziaWG or TUN transport. A router whose links need
#                          more gets the lite build instead.
#   --no-verify            install the package even where its sha256 cannot be
#                          checked against the release's checksums.txt (no list,
#                          no line for it, nothing here that computes a sha256).
#                          Without it such a package is refused. A sum that is
#                          there and does not match is refused either way.
#   (default: try vendored, fall back to Entware; Proxy0 on for a Keenetic.
#    The setup wizard asks about the core unless one of these flags did.)
set -eu

# The daemon hands its environment down to the self-update that runs this script,
# and one from before v0.32.127 still has what postinst started it with: the flags
# below of the run that installed it, its --sub= included. They are not this run's.
# The marker is how to tell: postinst sets it, a shell somebody types in has none.
if [ -n "${KEENETIC_XRAY_POSTINST:-}" ]; then
    unset KEENETIC_XRAY_POSTINST KEENETIC_XRAY_SETUP_FROM KEENETIC_XRAY_NO_PROXY0 \
        KEENETIC_XRAY_VARIANT KEENETIC_XRAY_CORE KEENETIC_XRAY_CORE_TAG KEENETIC_XRAY_CORE_FLAVOR
fi
# For this run alone. Out of the environment at once, so that it is not handed
# down to the daemon that opkg starts below: an update that one runs later must
# check its package whatever this run was told.
# "1" and nothing else: KEENETIC_XRAY_NO_VERIFY=0 used to switch the check off
# like any other value did.
NO_VERIFY=
if [ "${KEENETIC_XRAY_NO_VERIFY:-}" = 1 ]; then NO_VERIFY=1; fi
unset KEENETIC_XRAY_NO_VERIFY

REPO="kuzzrus/keenetic-xray-go"
# Suffixed with this shell's own PID ($$, POSIX-guaranteed, no mktemp
# dependency needed) rather than a bare fixed name: a second install.sh
# run starting before a first one finishes (a manual re-run racing the
# bot's own self_update, or two terminals) used to download into and
# `rm -f` the very same path, corrupting whichever's `opkg install` lost
# the race. Still on /opt (the Entware overlay, real flash), not /tmp --
# a router's /tmp tmpfs is often too small for a several-MB download.
#
# The exception is a router short of flash: the package would sit on /opt
# next to the agent it installs AND the core postinst then downloads, which
# on ~22 MB of flash does not fit. When /opt has under 40 MB free and /tmp
# has room for the package, it is kept in RAM instead.
free_kb() { { df -Pk "$1" 2>/dev/null || df -k "$1" 2>/dev/null; } | awk 'NR==2 {print $4}'; }
TMP_DIR=/opt
OPT_FREE="$(free_kb /opt)"
RAM_FREE="$(free_kb /tmp)"
case "$OPT_FREE" in *[!0-9]* | "") OPT_FREE= ;; esac # df said something unexpected: stay on /opt
case "$RAM_FREE" in *[!0-9]* | "") RAM_FREE= ;; esac
if [ -n "$OPT_FREE" ] && [ -n "$RAM_FREE" ] && [ "$OPT_FREE" -lt 40960 ] && [ "$RAM_FREE" -ge 8192 ]; then
    TMP_DIR=/tmp
fi
# Which of the two packages of this architecture. All of a packed program (UPX) is in
# RAM for as long as it runs, and it takes as much again to start; the kernel kills
# it where there is not that much. So a router with 128 MB of RAM gets the program
# unpacked, "_unpacked.ipk", if there is room for that: a flash that compresses holds
# it in a megabyte more than the packed one, any other disk in three times as much.
# On a first install the core comes after it, and that matters more: 7 MB unpacked,
# the smallest. (180 MB: internal/meminfo has the same number.)
UNPACKED=
MEM_TOTAL="$(awk '$1 == "MemTotal:" {print $2}' /proc/meminfo 2>/dev/null || true)"
case "$MEM_TOTAL" in *[!0-9]* | "") MEM_TOTAL= ;; esac
if [ -n "$MEM_TOTAL" ] && [ "$MEM_TOTAL" -lt 184320 ] && [ -n "$OPT_FREE" ]; then
    un_min=40960
    case "$(awk '$2 == "/opt" {print $3}' /proc/mounts 2>/dev/null || true)" in
        *ubifs* | *jffs2*)
            un_min=13312
            [ ! -f /opt/sbin/keenetic-xray ] || un_min=3072
            ;;
    esac
    [ "$OPT_FREE" -lt "$un_min" ] || UNPACKED=1
fi
# In a directory of this run's own, that nobody but root can get into. The
# package used to be a file with a name anybody could work out ahead of time,
# and /tmp is for everybody to write to: whatever was put there under that name
# first -- a link to some other file, say -- is what root then downloaded into
# and handed to opkg. mkdir does not follow a link and fails on a name that is
# taken. A name that is taken is left alone -- whatever it is, it is not this
# run's to remove -- and the next one is tried.
TMP_OWN=
_n=0
while [ "$_n" -lt 8 ]; do
    if (umask 077 && mkdir "$TMP_DIR/keenetic-xray-install.$$.$_n") 2>/dev/null; then
        TMP_OWN="$TMP_DIR/keenetic-xray-install.$$.$_n"
        break
    fi
    _n=$((_n + 1))
done
if [ -z "$TMP_OWN" ]; then
    echo "keenetic-xray: cannot make a directory in $TMP_DIR to download the package into" >&2
    exit 1
fi
TMP_IPK="$TMP_OWN/keenetic-xray.ipk"
# Cleaned up on every exit path -- set -e above means a failed `opkg
# install` would otherwise skip a plain trailing `rm`, leaving it behind
# on the router's limited flash (same reasoning as packaging/build-ipk.sh's
# own trap). Only ever removes this invocation's own directory.
trap 'rm -rf "$TMP_OWN"' EXIT

for arg in "$@"; do
    case "$arg" in
        --xray-core=*)       export KEENETIC_XRAY_CORE="${arg#--xray-core=}" ;;
        --xray-core-tag=*)   export KEENETIC_XRAY_CORE_TAG="${arg#--xray-core-tag=}" ;;
        --xray-core-flavor=*) export KEENETIC_XRAY_CORE_FLAVOR="${arg#--xray-core-flavor=}" ;;
        --lite)              export KEENETIC_XRAY_CORE_FLAVOR=lite ;;
        --superlite)         export KEENETIC_XRAY_CORE_FLAVOR=superlite ;;
        --sub=* | --from=*)  export KEENETIC_XRAY_SETUP_FROM="${arg#*=}" ;;
        --vless=*)           export KEENETIC_XRAY_SETUP_FROM="${arg#--vless=}" ;;
        vless://* | http://* | https://*) export KEENETIC_XRAY_SETUP_FROM="$arg" ;;
        --no-proxy0)         export KEENETIC_XRAY_NO_PROXY0=1 ;;
        --no-verify)         NO_VERIFY=1 ;;
        --mini)             export KEENETIC_XRAY_VARIANT=mini ;;
        --full)            export KEENETIC_XRAY_VARIANT=full ;;
        *) echo "keenetic-xray: unknown option: $arg" >&2; exit 2 ;;
    esac
done

# fetch <url> [output-file] -- prints to stdout if no output file is
# given. Prefers curl over wget: confirmed on real hardware that some
# routers' built-in wget (a minimal busybox build) doesn't support HTTPS
# at all ("not an http or ftp url" for an https:// URL) while curl on
# the same device handles it fine. Falls back to wget for routers where
# it's the other way around.
#
# Bounded, deliberately: neither curl nor wget has a default timeout, so
# a router WAN that accepts the connection but then stalls (seen on real
# hardware on other fetches in this project -- ISP/DPI interference is
# the leading suspect) used to hang this call forever. For a plain `curl
# | sh` run that's just a stuck terminal; for the self_update bot action
# (internal/botcontrol/commands.go) it was silent and indefinite --
# nothing ever reaches the exit-code check that logs a failure, because
# there never is one. 15s to open the connection, 180s total is generous
# for the .ipk (a few MB) even on a slow mobile uplink, and turns a
# permanent hang into a bounded, reported failure.
#
# A curl that fails gets two more tries (the same ladder as the Go side,
# internal/netfetch): IPv4 with a small TLS ClientHello (`-4 --curves
# X25519` -- today's post-quantum key share makes the ClientHello big
# enough for some DPI boxes and old TLS stacks to choke on), then, when
# keenetic-xray already runs (an update, a reinstall), through its own
# tunnel. Each try's stdout output is buffered (curl_once), so one that
# dies half-way can't leave its partial output in front of the next's.
#
# Once keenetic-xray is there curl may go (3 MB of flash): it downloads by
# itself then, the same three ways (v0.32.130 and later).
fetch() {
    url="$1"
    out="${2:-}"
    if command -v curl >/dev/null 2>&1; then
        fetch_curl "$url" "$out"
        return
    fi
    if [ -x /opt/sbin/keenetic-xray ]; then
        if [ -n "$out" ]; then
            /opt/sbin/keenetic-xray internal fetch "$url" -o "$out" && return 0
        else
            /opt/sbin/keenetic-xray internal fetch "$url" && return 0
        fi
    fi
    if [ -n "$out" ]; then
        wget -q -T 180 "$url" -O "$out"
    else
        wget -qO- -T 180 "$url"
    fi
}

fetch_curl() {
    fc_url="$1"
    fc_out="$2"
    curl_once "$fc_url" "$fc_out" && return 0
    curl_once "$fc_url" "$fc_out" -4 --curves X25519 && return 0
    fc_proxy="$(tunnel_proxy)"
    [ -n "$fc_proxy" ] || return 1
    echo "keenetic-xray: $fc_url напрямую не скачивается — пробую через туннель keenetic-xray" >&2
    curl_once "$fc_url" "$fc_out" --proxy "$fc_proxy"
}

# curl_once <url> <out|""> [extra curl args...] -- to stdout only once the
# whole body is in: text only (the release JSON, checksums.txt).
curl_once() {
    co_url="$1"
    co_out="$2"
    shift 2
    if [ -n "$co_out" ]; then
        curl -fsSL --connect-timeout 15 --max-time 180 "$@" "$co_url" -o "$co_out"
        return
    fi
    co_body="$(curl -fsSL --connect-timeout 15 --max-time 180 "$@" "$co_url")" || return 1
    printf '%s\n' "$co_body"
}

# tunnel_proxy prints the proxy URL of a running keenetic-xray's tunnel:
# $KEENETIC_XRAY_FETCH_PROXY (the bot's self-update sets it), else the
# enabled port of an existing config. Nothing on a first install.
tunnel_proxy() {
    if [ -n "${KEENETIC_XRAY_FETCH_PROXY:-}" ]; then
        echo "$KEENETIC_XRAY_FETCH_PROXY"
        return 0
    fi
    tp_cfg="/opt/etc/keenetic-xray/config.json"
    [ -r "$tp_cfg" ] || return 0
    if grep -q '"socks_disabled"[[:space:]]*:[[:space:]]*true' "$tp_cfg"; then
        grep -q '"http_disabled"[[:space:]]*:[[:space:]]*true' "$tp_cfg" && return 0
        tp_scheme=http
        tp_port="$(sed -n 's/.*"http_port": *\([0-9][0-9]*\).*/\1/p' "$tp_cfg" | head -n 1)"
    else
        tp_scheme=socks5h
        tp_port="$(sed -n 's/.*"socks_port": *\([0-9][0-9]*\).*/\1/p' "$tp_cfg" | head -n 1)"
    fi
    if [ -n "$tp_port" ]; then
        echo "$tp_scheme://127.0.0.1:$tp_port"
    fi
    return 0
}

# Ask opkg itself which architecture tags it accepts, rather than
# parsing `uname -m` -- opkg's own architecture list is exactly what a
# .ipk's Architecture: field is matched against, so asking opkg directly
# can't disagree with what we actually need. `opkg print-architecture`
# prints lines of the form "arch <name> <priority>".
detect_arch() {
    archs="$(opkg print-architecture)"
    for candidate in aarch64-3.10 mipsel-3.4; do
        if echo "$archs" | grep -qw "$candidate"; then
            echo "$candidate"
            return 0
        fi
    done
    echo "keenetic-xray: unsupported architecture -- this router's opkg reports:" >&2
    echo "$archs" >&2
    echo "keenetic-xray: only aarch64-3.10 and mipsel-3.4 are supported." >&2
    return 1
}

ARCH="$(detect_arch)"
echo "keenetic-xray: detected architecture $ARCH"

# Ask the GitHub API for the latest release's asset list instead of
# hardcoding a version number here -- a static URL would go stale the
# moment a new release ships, since asset filenames embed the version.
#
# An update that the agent starts names the release this very script was cut
# from (KEENETIC_XRAY_RELEASE_TAG), so that the script and the package it
# installs are of one version. Taken out of the environment at once: the daemon
# that opkg starts below would hand it down to every update after this one.
RELEASE_TAG="${KEENETIC_XRAY_RELEASE_TAG:-}"
unset KEENETIC_XRAY_RELEASE_TAG
case "$RELEASE_TAG" in
    "") API_URL="https://api.github.com/repos/${REPO}/releases/latest" ;;
    *[!0-9.v]* | [!v]*)
        echo "keenetic-xray: not a release tag: $RELEASE_TAG" >&2
        exit 2
        ;;
    *) API_URL="https://api.github.com/repos/${REPO}/releases/tags/${RELEASE_TAG}" ;;
esac
RELEASE_JSON="$(fetch "$API_URL")"
# asset_url <pattern> -- the first asset whose name ends like that, if any.
asset_url() {
    printf '%s\n' "$RELEASE_JSON" \
        | grep -o "\"browser_download_url\": *\"[^\"]*$1\"" \
        | sed -e 's/.*"\(https[^"]*\)"/\1/' \
        | head -n 1
}
ASSET_URL=
if [ -n "$UNPACKED" ]; then
    ASSET_URL="$(asset_url "_${ARCH}_unpacked\.ipk")"
fi
[ -n "$ASSET_URL" ] || ASSET_URL="$(asset_url "_${ARCH}\.ipk")"
if [ -z "$ASSET_URL" ]; then
    echo "keenetic-xray: could not find a .ipk for $ARCH in the latest release ($API_URL)" >&2
    exit 1
fi

echo "keenetic-xray: downloading $ASSET_URL"
fetch "$ASSET_URL" "$TMP_IPK"

# sha256_of <file> -- its sha256, by whatever this router has for that:
# sha256sum (busybox's or coreutils'), openssl, or -- on an update -- the
# program that is installed already, if it is recent enough to know
# `internal sha256`. Prints nothing where there is none of them.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    elif [ -x /opt/sbin/keenetic-xray ]; then
        /opt/sbin/keenetic-xray internal sha256 "$1" 2>/dev/null || true
    fi
}

# unverified <what is missing> <what to do> -- the package cannot be checked:
# goes on if --no-verify said so, and is the end of this run if not.
unverified() {
    if [ -n "$NO_VERIFY" ]; then
        echo "keenetic-xray: $1 -- installing unverified, as --no-verify says" >&2
        return 0
    fi
    echo "keenetic-xray: $1 -- not installing a package that cannot be checked. $2" >&2
    exit 1
}

# REL-01: the package is checked against the release's own checksums.txt
# (release.yml extends goreleaser's checksums.txt with each .ipk's sha256 once
# it's built) before opkg sees it. opkg removes the installed version first and
# unpacks the new one after that, so a package that was cut short on the way
# leaves the router with neither -- and all of this runs as root, straight off
# the network. It used to install unverified wherever the list, the line for
# this package or sha256sum was missing; now that takes --no-verify, which a
# person says. The agent's own update never does.
ASSET_NAME="$(basename "$ASSET_URL")"
CHECKSUMS_URL="$(asset_url "checksums\.txt")"
WANT_SUM=""
if [ -n "$CHECKSUMS_URL" ]; then
    WANT_SUM="$(fetch "$CHECKSUMS_URL" | grep "  ${ASSET_NAME}\$" | awk '{print $1}' | head -n 1)"
fi
GOT_SUM="$(sha256_of "$TMP_IPK")"
if [ -z "$WANT_SUM" ]; then
    unverified "no checksum for ${ASSET_NAME} in the release" "Try again later, or say --no-verify."
elif [ -z "$GOT_SUM" ]; then
    unverified "nothing here computes a sha256 (no sha256sum, no openssl)" "opkg install coreutils-sha256sum, or say --no-verify."
elif [ "$GOT_SUM" != "$WANT_SUM" ]; then
    echo "keenetic-xray: checksum mismatch for $ASSET_URL: got $GOT_SUM, want $WANT_SUM -- refusing to install" >&2
    exit 1
fi

# opkg removes the installed version first and unpacks the new one after that: if
# it turns out not to fit then, the router is left with neither. The package takes
# about what the program inside does, which comes packed; unpacked, a third more, on
# a flash that compresses it. The old one makes room, unless it is still running
# somewhere after the package has stopped the daemon.
cache_dir="${KEENETIC_XRAY_LOG_DIR:-/opt/var/log/keenetic-xray}"
fits() {
    [ -f /opt/sbin/keenetic-xray ] || return 0 # a first install: nothing to lose
    if [ -z "$OPT_FREE" ] || [ "$OPT_FREE" -ge 40960 ]; then return 0; fi
    [ "$TMP_DIR" = /tmp ] || sync # df counts what is not written yet at its worst
    fi_have="$(free_kb /opt)"
    fi_need=$(($(wc -c <"$TMP_IPK") / 1024))
    case "$ASSET_URL" in *_unpacked.ipk) fi_need=$((fi_need * 4 / 3)) ;; esac
    fi_need=$((fi_need + 512))
    fi_old=$(($(wc -c </opt/sbin/keenetic-xray) / 1024))
    [ "$fi_old" -lt 6144 ] || fi_old=$((fi_old / 3)) # an unpacked one: 10 MB, 4 on the flash
    fi_hint=""
    for fi_pid in $(ls -l /proc/[0-9]*/exe 2>/dev/null | sed -n 's|.*/proc/\([0-9]*\)/exe -> .*sbin/keenetic-xray$|\1|p'); do
        tr '\0' '\n' <"/proc/$fi_pid/cmdline" 2>/dev/null | grep -qx daemon && continue
        fi_hint=" Закройте keenetic-xray в других окнах SSH, он держит место."
    done
    [ -n "$fi_hint" ] || fi_have=$((fi_have + fi_old))
    [ "$fi_have" -lt "$fi_need" ] || return 0
    # Only the unpromoted candidate is disposable. Keep the package
    # pinned for emergency rollback even on a nearly full flash.
    fi_candidate="$cache_dir/watchdog-next.ipk"
    if [ -f "$fi_candidate" ] && [ ! -L "$fi_candidate" ] && rm -f "$fi_candidate"; then
        sync
        fi_have="$(free_kb /opt)"
        case "$fi_have" in *[!0-9]* | "") fi_have=0 ;; esac
        [ -n "$fi_hint" ] || fi_have=$((fi_have + fi_old))
        [ "$fi_have" -lt "$fi_need" ] || return 0
    fi
    echo "keenetic-xray: на /opt не хватит места для обновления: нужно $fi_need КБ, найдётся $fi_have.$fi_hint Установленная версия не тронута." >&2
    return 1
}
fits || exit 1

opkg install "$TMP_IPK"

# Optional offline rollback. Reuse this verified download only on roomy
# storage. It becomes a rollback package only after the running agent has
# confirmed the version works and checked the exact package hash again.
if [ "$TMP_DIR" = /opt ] && [ -n "$WANT_SUM" ] && [ "$GOT_SUM" = "$WANT_SUM" ] &&
    [ "$(free_kb /opt)" -ge 40960 ] 2>/dev/null; then
    if mkdir -p "$cache_dir" && [ "$(free_kb "$cache_dir")" -ge 40960 ] 2>/dev/null; then
        mv -f "$TMP_IPK" "$cache_dir/watchdog-next.ipk" || echo "keenetic-xray: offline rollback cache unavailable" >&2
    fi
fi
