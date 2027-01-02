#!/bin/sh
# server-install.sh -- one-shot installer for keenetic-xray-control-server
# on a systemd VPS. It:
#   1. downloads the latest release binary for this host's architecture
#      into /usr/local/bin,
#   2. creates a "keenetic-xray" system user and the config/state dirs,
#   3. installs a hardened systemd unit,
#   4. runs the interactive `setup` wizard (writes config.json, generates
#      a bearer token per router, prints the cert fingerprint), and
#   5. enables and starts the service.
#
# The router installer (install.sh) is unrelated -- this one never runs
# on a router.
#
# Usage (on the VPS, as root):
#   curl -fsSL https://raw.githubusercontent.com/kuzzrus/keenetic-xray-go/main/server-install.sh | sudo sh
set -eu

REPO="kuzzrus/keenetic-xray-go"
# The two overrides are for test-install.sh, which installs from local files.
# Without the first, the units and the update script are those of the release
# whose binary is installed, fetched by its tag (see below).
RAW="${KEENETIC_XRAY_CS_RAW:-}"
BIN_PATH="/usr/local/bin/keenetic-xray-control-server"
SERVICE="keenetic-xray-control-server"
UNIT_DIR="/etc/systemd/system"
SCRIPT_DIR="/usr/local/lib/keenetic-xray"
CONFIG_DIR="/etc/keenetic-xray-control-server"
STATE_DIR="/var/lib/keenetic-xray-control-server"
SVC_USER="keenetic-xray"

die() { echo "server-install: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (pipe into 'sudo sh', or run 'sudo sh server-install.sh')"
[ -d /run/systemd/system ] || die "this installer targets systemd only; /run/systemd/system is not present"
command -v useradd >/dev/null 2>&1 || die "useradd not found; create the '${SVC_USER}' user manually and re-run"

# One at a time: of two, each would take the restart by the other for a crash, and
# roll back.
if command -v flock >/dev/null 2>&1; then
    exec 9>/run/keenetic-xray-server-install.lock
    flock -n 9 || {
        echo "server-install: another installation is running, waiting for it"
        flock -w 600 9 || die "the other installation does not end"
    }
fi

# fetch <url> [outfile] -- prints to stdout when no outfile is given.
# Prefers curl; falls back to wget. Mirrors install.sh: some minimal
# wget builds can't do HTTPS, and vice versa on other boxes. Bounded, so
# a stalled connection fails instead of hanging the install -- or the
# self-update oneshot that re-runs this script. A curl that fails gets
# one more try over IPv4 with a small TLS ClientHello (`-4 --curves
# X25519`), as in install.sh; stdout output is buffered per try.
fetch() {
    _url="$1"
    _out="${2:-}"
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$_out" ]; then
            curl -fsSL --connect-timeout 15 --max-time 180 "$_url" -o "$_out" ||
                curl -fsSL --connect-timeout 15 --max-time 180 -4 --curves X25519 "$_url" -o "$_out"
        else
            _body="$(curl -fsSL --connect-timeout 15 --max-time 180 "$_url")" ||
                _body="$(curl -fsSL --connect-timeout 15 --max-time 180 -4 --curves X25519 "$_url")" ||
                return 1
            printf '%s\n' "$_body"
        fi
    else
        if [ -n "$_out" ]; then wget -q -T 180 -O "$_out" "$_url"; else wget -q -T 180 -O- "$_url"; fi
    fi
}

case "$(uname -m)" in
    x86_64 | amd64) ARCH=amd64 ;;
    aarch64 | arm64) ARCH=arm64 ;;
    *) die "unsupported architecture '$(uname -m)' -- prebuilt control-server binaries exist for amd64 and arm64 only" ;;
esac
echo "server-install: architecture ${ARCH}"

API_URL="${KEENETIC_XRAY_CS_RELEASE:-https://api.github.com/repos/${REPO}/releases/latest}"
RELEASE_JSON="$(fetch "$API_URL")"
ASSET_URL="$(printf '%s\n' "$RELEASE_JSON" \
    | grep -o "\"browser_download_url\": *\"[^\"]*keenetic-xray-control-server-linux-${ARCH}\"" \
    | sed -e 's/.*"\([^"]*\)"/\1/' \
    | head -n 1)"
[ -n "$ASSET_URL" ] || die "no keenetic-xray-control-server-linux-${ARCH} asset in the latest release (${API_URL})"
# goreleaser publishes a single sha256 checksums.txt alongside every
# release's binaries (see .goreleaser.yaml's `checksum:` block) -- same
# release response, so it can't disagree with $ASSET_URL on version.
CHECKSUMS_URL="$(printf '%s\n' "$RELEASE_JSON" \
    | grep -o '"browser_download_url": *"[^"]*checksums\.txt"' \
    | sed -e 's/.*"\([^"]*\)"/\1/' \
    | head -n 1)"
[ -n "$CHECKSUMS_URL" ] || die "no checksums.txt asset in the latest release (${API_URL})"
# The units and the update script come from the commit this release was cut
# from, not from `main`: that is what was tested with this binary, and a commit
# gets into `main` with no tag, no draft and none of a release's tests.
if [ -z "$RAW" ]; then
    TAG="$(printf '%s\n' "$RELEASE_JSON" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
    case "$TAG" in
        "" | *[!0-9.v]* | [!v]*) die "no release tag in the answer of ${API_URL}" ;;
    esac
    RAW="https://raw.githubusercontent.com/${REPO}/${TAG}/packaging/server"
fi

echo "server-install: downloading ${ASSET_URL}"
# Next to $BIN_PATH, not in /tmp: the `mv` onto it below has to be a
# rename within one filesystem, which is atomic. From /tmp -- often a
# tmpfs -- mv falls back to copying onto the live path, and an
# interrupted copy, or a service start in the middle of one, leaves or
# runs a partial binary (2026-09-27 external review, R-7). Same for the
# backup the rollback moves back.
install -d -m 0755 "$(dirname "$BIN_PATH")"
TMP_BIN="$(mktemp "${BIN_PATH}.new.XXXXXX")"
PREV_BIN=""
STAGE="$(mktemp -d)" # the other files: new/ as downloaded, prev/ as they were
# Whatever is left of these: nothing at $TMP_BIN once it is in place, and
# $PREV_BIN is empty until the backup is made (`rm -f ""` is a silent no-op).
trap 'rm -f "$TMP_BIN" "$PREV_BIN"; rm -rf "$STAGE"' EXIT
fetch "$ASSET_URL" "$TMP_BIN"

# INST-03: the old version of this script went straight from download to
# `mv` onto the live path -- no checksum, no smoke test, and no way back
# if the new binary turned out to be broken (wrong arch, truncated
# download, bad build). Verify against goreleaser's own checksums.txt
# first, then prove the binary actually runs, before it ever touches
# $BIN_PATH.
WANT_SUM="$(fetch "$CHECKSUMS_URL" | grep "  keenetic-xray-control-server-linux-${ARCH}\$" | awk '{print $1}' | head -n 1)"
[ -n "$WANT_SUM" ] || die "no checksum for keenetic-xray-control-server-linux-${ARCH} in ${CHECKSUMS_URL}"
GOT_SUM="$(sha256sum "$TMP_BIN" | awk '{print $1}')"
[ "$GOT_SUM" = "$WANT_SUM" ] || die "checksum mismatch for ${ASSET_URL}: got ${GOT_SUM}, want ${WANT_SUM}"

chmod 0755 "$TMP_BIN"
"$TMP_BIN" version >/dev/null 2>&1 \
    || die "downloaded binary does not run ('$TMP_BIN version' failed its smoke test) -- not installing it"

# Everything is downloaded before anything is changed: a connection that breaks
# half way must not leave a new binary next to old units, not even started.
#
# Self-update path: the control-server runs unprivileged and can't swap
# its own binary or restart itself. The .path unit watches a trigger file
# the service *can* create (the Telegram "Обновить сервер" button), and
# fires a root oneshot that re-runs this installer.
FILES="${SERVICE}.service ${SERVICE}-update.service ${SERVICE}-update.path control-server-self-update.sh"
mkdir "$STAGE/new" "$STAGE/prev"
for _f in $FILES; do
    fetch "${RAW}/${_f}" "$STAGE/new/$_f"
    [ -s "$STAGE/new/$_f" ] || die "${RAW}/${_f} is empty"
done

# place <from-dir> <file> -- puts one of $FILES where it belongs, by a rename: an
# update runs from control-server-self-update.sh itself, and a shell reads its
# script as it goes.
place() {
    case "$2" in
        *.sh) _dst="$SCRIPT_DIR/$2" _mode=0755 ;;
        *) _dst="$UNIT_DIR/$2" _mode=0644 ;;
    esac
    install -m "$_mode" "$1/$2" "$_dst.new"
    mv "$_dst.new" "$_dst"
}

# healthy -- has the service been up, as one and the same process, for some seconds?
# Right after a restart systemd calls everything active, a program that is about to
# crash as well.
healthy() {
    _pid=""
    _n=0
    while [ "$_n" -lt 10 ]; do
        sleep 1
        systemctl is-active --quiet "$SERVICE" || return 1
        _now="$(systemctl show -p MainPID "$SERVICE")"
        [ -z "$_pid" ] || [ "$_now" = "$_pid" ] || return 1
        _pid="$_now"
        _n=$((_n + 1))
    done
}

# Keep what is there now, so a new version that passes its own smoke test but
# still fails to actually run as the service (bad config migration, a
# runtime-only crash) can be rolled back automatically below, instead of
# leaving the server on a broken binary with no way back short of a manual
# reinstall.
if [ -e "$BIN_PATH" ]; then
    PREV_BIN="$(mktemp "${BIN_PATH}.prev.XXXXXX")"
    cp -p "$BIN_PATH" "$PREV_BIN"
    for _f in $FILES; do
        for _d in "$UNIT_DIR" "$SCRIPT_DIR"; do
            [ ! -e "$_d/$_f" ] || cp -p "$_d/$_f" "$STAGE/prev/$_f"
        done
    done
fi

id "$SVC_USER" >/dev/null 2>&1 \
    || useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$SVC_USER"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0700 "$CONFIG_DIR" "$STATE_DIR"

echo "server-install: installing the program and its systemd units"
install -d -m 0755 "$SCRIPT_DIR"
for _f in $FILES; do place "$STAGE/new" "$_f"; done
mv "$TMP_BIN" "$BIN_PATH"
systemctl daemon-reload
rm -f "$STATE_DIR/update.request" # this is the update; the unit would start another
systemctl enable --now "${SERVICE}-update.path" >/dev/null 2>&1 || true

# Re-running the installer is the update path: the new binary is already
# in place above. Only run the wizard on a first install (no config yet);
# otherwise keep the existing config untouched -- reconfigure later with
# `keenetic-xray-control-server setup`.
if [ -s "${CONFIG_DIR}/config.json" ]; then
    echo "server-install: config already present -- keeping it (run 'keenetic-xray-control-server setup' to change it)"
elif [ -e /dev/tty ]; then
    echo "server-install: running the setup wizard"
    # INST-04: /dev/tty existing as a device node doesn't prove anyone is
    # actually there to answer prompts -- e.g. this installer invoked
    # from an automated/unattended provisioning pipeline where /dev/tty
    # still resolves to some stale controlling terminal. Bound the wait
    # so that case fails into the same "finish manually" guidance the
    # no-tty branch below already gives, instead of hanging indefinitely
    # -- and, since this runs under `set -eu`, an unguarded failure here
    # would otherwise abort the whole script without that guidance.
    _setup_ok=1
    if command -v timeout >/dev/null 2>&1; then
        KEENETIC_XRAY_CS_CONFIG="${CONFIG_DIR}/config.json" timeout 300 "$BIN_PATH" setup </dev/tty || _setup_ok=0
    else
        KEENETIC_XRAY_CS_CONFIG="${CONFIG_DIR}/config.json" "$BIN_PATH" setup </dev/tty || _setup_ok=0
    fi
    chown -R "${SVC_USER}:${SVC_USER}" "$CONFIG_DIR" "$STATE_DIR" # what root has just written
    if [ "$_setup_ok" = 0 ]; then
        echo "server-install: setup wizard failed, was cancelled, or timed out -- finish manually:" >&2
        echo "  KEENETIC_XRAY_CS_CONFIG=${CONFIG_DIR}/config.json ${BIN_PATH} setup" >&2
        echo "  systemctl enable --now keenetic-xray-control-server" >&2
        exit 1
    fi
else
    echo "server-install: no controlling terminal -- finish manually:" >&2
    echo "  KEENETIC_XRAY_CS_CONFIG=${CONFIG_DIR}/config.json ${BIN_PATH} setup" >&2
    echo "  systemctl enable --now keenetic-xray-control-server" >&2
    exit 0
fi

chown -R "${SVC_USER}:${SVC_USER}" "$CONFIG_DIR" "$STATE_DIR"

# `enable` (persist) + `restart` (start if stopped, replace the running
# process if not) -- `enable --now` alone would leave an already-running
# old binary in place on an update.
echo "server-install: (re)starting the service"
systemctl enable "$SERVICE" >/dev/null 2>&1 || true
systemctl restart "$SERVICE" || true # healthy has the last word

if healthy; then
    VERSION="$("$BIN_PATH" version 2>/dev/null || echo '?')"
    echo "server-install: ${SERVICE} $VERSION is running"
    exit 0
fi

echo "server-install: the service did not come up, or did not stay up; recent logs:" >&2
journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true

# The new binary smoke-tested fine standalone but still failed as the
# actual service (bad config migration, a runtime-only crash) -- roll
# back to whatever was running before this install/update, if anything.
[ -n "$PREV_BIN" ] || die "the service failed to start and there is no previous binary to roll back to"

echo "server-install: rolling back to the previous version" >&2
mv "$PREV_BIN" "$BIN_PATH"
PREV_BIN=""
for _f in $FILES; do
    [ ! -e "$STAGE/prev/$_f" ] || place "$STAGE/prev" "$_f"
done
systemctl daemon-reload
systemctl restart "$SERVICE" || true
if healthy; then
    echo "server-install: rolled back -- the previous version is running again" >&2
else
    echo "server-install: the previous version does not stay up either; recent logs:" >&2
    journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
fi
exit 1
