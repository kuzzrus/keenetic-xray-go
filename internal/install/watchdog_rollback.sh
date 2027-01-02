# shellcheck shell=sh
# Appended to the generated cron script. The agent itself cannot run.
# shellcheck disable=SC2154
[ "$rc" -ge 126 ] || exit 0
dir=${LOG%/*}
marker="$dir/self-update.json"
[ -f "$marker" ] || exit 0
ps | grep -q '[o]pkg' && exit 0
fail() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') rollback FAILED: $*" >>"$LOG"
    exit 0
}
command -v sha256sum >/dev/null 2>&1 || command -v openssl >/dev/null 2>&1 || fail "no SHA-256 tool (opkg install coreutils-sha256sum)"
# Claim once before downloading. A missing verifier leaves the marker usable.
attempt="$marker.shell-rollback"
mv "$marker" "$attempt" || exit 0
want=$(sed -n 's/.*"sha256": *"\([^"]*\)".*/\1/p' "$attempt")
case "$want" in *[!0-9a-fA-F]*) fail "invalid SHA-256" ;; esac
[ "${#want}" -eq 64 ] || fail "missing or invalid SHA-256"
want=$(printf '%s' "$want" | tr A-F a-f)

# Never pipe a failed hash command into a successful parser.
verify() {
    [ -s "$1" ] && [ ! -L "$1" ] || return 1
    if command -v sha256sum >/dev/null 2>&1; then
        line=$(sha256sum <"$1") || return 1
        got=${line%% *}
    elif command -v openssl >/dev/null 2>&1; then
        line=$(openssl dgst -sha256 <"$1") || return 1
        got=${line##* }
    else
        fail "no SHA-256 tool"
    fi
    [ "$got" = "$want" ]
}

ipk="$dir/watchdog-rollback.ipk"
if verify "$ipk"; then
    echo "rollback: verified cached package" >>"$LOG"
else
    url=$(sed -n 's/.*"ipk_url": *"\([^"]*\)".*/\1/p' "$attempt")
    case "$url" in https://github.com/@REPO@/releases/download/v*/*.ipk) ;; *) fail "invalid package URL" ;; esac
    echo "$(date '+%Y-%m-%d %H:%M:%S') the binary cannot run -- rolling back to $url" >>"$LOG"
    # A small flash need not hold a second package. Prefer RAM, as in install.sh.
    root=$dir
    if [ "$({ df -Pk /tmp || df -k /tmp; } | awk 'NR==2 {print $4}')" -ge 8192 ] 2>/dev/null; then
        root=/tmp
    fi
    # As in install.sh, claim a private directory even on minimal Entware.
    work=
    for n in 0 1 2 3 4 5 6 7; do
        candidate="$root/keenetic-xray-rollback.$$.$n"
        if (umask 077 && mkdir "$candidate") 2>/dev/null; then
            work=$candidate
            break
        fi
    done
    [ -n "$work" ] || fail "no temporary directory"
    ipk="$work/rollback.ipk"
    trap 'rm -f "$ipk"; rmdir "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    # Retry a lost connection, never a checksum failure or an opkg invocation.
    for delay in 0 15 45; do
        if [ "$delay" -gt 0 ]; then
            echo "rollback: download failed, retrying in ${delay}s" >>"$LOG"
            sleep "$delay" || fail "retry interrupted"
            [ ! -f "$marker" ] || fail "a newer update has started"
            "$INIT" status >/dev/null 2>&1 && exit 0
        fi
        { curl -fsSL --connect-timeout 15 --max-time 180 -o "$ipk" "$url" ||
            wget -q -T 180 -O "$ipk" "$url"; } >>"$LOG" 2>&1 && break
        [ "$delay" -lt 45 ] || fail "download failed"
    done
    verify "$ipk" || fail "SHA-256 mismatch or unreadable package"
fi
[ ! -f "$marker" ] || fail "a newer update has started"
"$INIT" status >/dev/null 2>&1 && exit 0
ps | grep -q '[o]pkg' && fail "opkg busy"
if opkg install --force-downgrade --force-reinstall "$ipk" >>"$LOG" 2>&1; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') rollback installed" >>"$LOG"
else
    echo "$(date '+%Y-%m-%d %H:%M:%S') rollback FAILED" >>"$LOG"
fi
"$INIT" start >>"$LOG" 2>&1
