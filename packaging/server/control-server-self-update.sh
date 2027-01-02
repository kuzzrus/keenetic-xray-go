#!/bin/sh
# control-server-self-update.sh -- run as root by
# keenetic-xray-control-server-update.service, which is triggered by the
# .path unit when the unprivileged control-server creates
# /var/lib/keenetic-xray-control-server/update.request (the Telegram
# "Обновить сервер" button).
#
# It just re-runs server-install.sh, whose re-run path downloads the
# latest release binary, keeps config.json untouched, reinstalls the
# units and restarts the service. On success the *new* process reports
# its own arrival (see notifyIfUpdated in cmd/keenetic-xray-control-server) --
# but on failure nothing else ever will: the old process is still running
# and has no way to know this ran at all, so this script DMs the
# configured chats itself before exiting non-zero.
set -u

REQ=/var/lib/keenetic-xray-control-server/update.request
REPO="kuzzrus/keenetic-xray-go"
# The two overrides are for test-install.sh.
INSTALLER="${KEENETIC_XRAY_CS_INSTALLER:-}"
RELEASE="${KEENETIC_XRAY_CS_RELEASE:-https://api.github.com/repos/${REPO}/releases/latest}"
CONFIG=/etc/keenetic-xray-control-server/config.json

# Clear the trigger first so the .path unit re-arms and a later button
# press fires again.
rm -f "$REQ"

# Bounded: a stalled connection must not hold this oneshot (and with it
# the .path trigger) forever. The unit's TimeoutStartSec is the backstop.
if command -v curl >/dev/null 2>&1; then
    # A failed try gets one more over IPv4 with a small TLS ClientHello,
    # as in install.sh.
    fetch() {
        curl -fsSL --connect-timeout 15 --max-time 180 "$1" -o "$2" ||
            curl -fsSL --connect-timeout 15 --max-time 180 -4 --curves X25519 "$1" -o "$2"
    }
else
    fetch() { wget -q -T 180 -O "$2" "$1"; }
fi

# The installer that runs here as root is the one the latest release was cut
# from, fetched by that release's tag, and it is told to install that release.
# It used to come from `main`, which a commit reaches with no tag, no draft
# and none of a release's tests -- and brought units that could be of another
# version than the binary they start.
#
# release_installer <file> -- the address of that installer into $INSTALLER,
# its release into the installer's own KEENETIC_XRAY_CS_RELEASE.
release_installer() {
    fetch "$RELEASE" "$1" || return 1
    tag="$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$1" | head -n 1)"
    case "$tag" in
        "" | *[!0-9.v]* | [!v]*)
            echo "control-server-self-update: no release tag in the answer of $RELEASE" >&2
            return 1
            ;;
    esac
    INSTALLER="https://raw.githubusercontent.com/${REPO}/${tag}/server-install.sh"
    export KEENETIC_XRAY_CS_RELEASE="https://api.github.com/repos/${REPO}/releases/tags/${tag}"
}

# Download-then-run, not `fetch ... | sh`: a pipeline's exit status is the
# *last* command's -- a fetch failure that produces no output would leave
# `sh` running an empty script and exiting 0, masking the real failure
# just as it did on the router agent's own self-update before the same
# fix there (internal/botcontrol/commands.go's selfUpdate).
if TMP="$(mktemp)" && { [ -n "$INSTALLER" ] || release_installer "$TMP"; } && fetch "$INSTALLER" "$TMP"; then
    sh "$TMP"
    rc=$?
else
    rc=$?
fi
rm -f "$TMP"

if [ "$rc" -ne 0 ] && command -v curl >/dev/null 2>&1; then
    if systemctl is-active --quiet keenetic-xray-control-server; then
        state="Сервер работает на прежней версии."
    else
        state="Сервер сейчас НЕ работает: зайди на него и посмотри journalctl -u keenetic-xray-control-server."
    fi
    token=$(sed -n 's/.*"telegram_token": *"\([^"]*\)".*/\1/p' "$CONFIG" 2>/dev/null | head -1)
    chats=$(sed -n '/"allowed_chat_ids"/,/]/p' "$CONFIG" 2>/dev/null | grep -o -- '-\{0,1\}[0-9]\{1,\}')
    if [ -n "$token" ]; then
        for chat in $chats; do
            # The URL carries the bot token, so it goes to curl as a config
            # file on stdin (-K -), never on the command line, where any
            # local user could read it from ps or /proc (printf is a shell
            # builtin, so it never gets an argv of its own).
            printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$token" \
                | curl -s --connect-timeout 15 --max-time 30 -K - -X POST \
                    -d "chat_id=${chat}" \
                    --data-urlencode "text=⚠️ Самообновление control-server не удалось (код $rc). $state Подробности об обновлении: journalctl -u keenetic-xray-control-server-update.service" \
                    >/dev/null 2>&1
        done
    fi
fi

exit "$rc"
