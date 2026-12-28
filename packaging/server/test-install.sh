#!/bin/sh
# test-install.sh <server-binary-v1> <server-binary-v2> <test-binary> -- installs,
# updates and rolls back the control server with server-install.sh, from local files. It
# needs root and a machine to throw away, with systemd: CI runs it
# (.github/workflows/test.yml), which also has the servers look for Telegram at $TELEGRAM.
set -eu

V1="$1" V2="$2" TESTS="$3"
TELEGRAM=127.0.0.1:18080
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
SVC=keenetic-xray-control-server
BIN=/usr/local/bin/$SVC
CONFIG_DIR=/etc/$SVC
REQUEST=/var/lib/$SVC/update.request
ARCH="$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')"

[ ! -e "$BIN" ] || { echo "$BIN is there already: not a machine to throw away" >&2; exit 1; }

D="$(mktemp -d)"
mkdir "$D/raw" "$D/release"
cp "$REPO"/packaging/server/* "$D/raw/"
export KEENETIC_XRAY_CS_RAW="file://$D/raw"
export KEENETIC_XRAY_CS_RELEASE="file://$D/release.json"

step() { echo; echo "=== $*"; }
fail() {
    echo "FAILED: $*" >&2
    systemctl status --no-pager "$SVC" "$SVC-update.service" "$SVC-update.path" >&2 || true
    journalctl --no-pager -n 60 -u "$SVC" -u "$SVC-update.service" >&2 || true
    exit 1
}
release() { # <binary> becomes the latest release
    _name="$SVC-linux-$ARCH"
    cp "$1" "$D/release/$_name"
    (cd "$D/release" && sha256sum "$_name" >checksums.txt)
    printf '{"assets": [\n{"browser_download_url": "file://%s/release/%s"},\n{"browser_download_url": "file://%s/release/checksums.txt"}\n]}\n' \
        "$D" "$_name" "$D" >"$D/release.json"
}
install_server() { sh "$REPO/server-install.sh"; }
pid() { systemctl show -p MainPID --value "$SVC"; }
running() { # <version> is what runs, and nothing is left lying about
    systemctl is-active --quiet "$SVC" || fail "the service is not running"
    "$BIN" version | grep -q -F "$1" || fail "installed: $("$BIN" version), want $1"
    cmp -s "$BIN" "/proc/$(pid)/exe" || fail "the process is not the installed program"
    for _f in "$BIN".* /etc/systemd/system/"$SVC"*.new /usr/local/lib/keenetic-xray/*.new; do
        [ ! -e "$_f" ] || fail "left behind: $_f"
    done
}

# The server must not talk to Telegram from here, and the update that the button
# starts has to use the local files as well.
mkdir -p "/etc/systemd/system/$SVC.service.d" "/etc/systemd/system/$SVC-update.service.d"
printf '[Service]\nIPAddressDeny=any\nIPAddressAllow=localhost\n' >"/etc/systemd/system/$SVC.service.d/test.conf"
cat >"/etc/systemd/system/$SVC-update.service.d/test.conf" <<X
[Service]
IPAddressDeny=any
IPAddressAllow=localhost
Environment=KEENETIC_XRAY_CS_RAW=$KEENETIC_XRAY_CS_RAW
Environment=KEENETIC_XRAY_CS_RELEASE=$KEENETIC_XRAY_CS_RELEASE
Environment=KEENETIC_XRAY_CS_INSTALLER=file://$REPO/server-install.sh
X

step "first install with nobody to answer the questions"
release "$V1"
setsid sh "$REPO/server-install.sh" </dev/null && fail "it claims to have set the server up"
[ -x "$BIN" ] || fail "the program is not installed"

step "setup by hand, as root, and a start"
printf '%s\n' 123456789:made-up-token-for-the-test 1001 127.0.0.1:18443 '' n |
    KEENETIC_XRAY_CS_CONFIG=$CONFIG_DIR/config.json "$BIN" setup
systemctl enable --now "$SVC"
sleep 3
running 0.0.1

step "the settings of another server, from the chat"
KEENETIC_XRAY_CS_CONFIG=$CONFIG_DIR/config.json KEENETIC_XRAY_CS_TEST_UNIT=$SVC KEENETIC_XRAY_CS_TEST_TELEGRAM=$TELEGRAM \
    "$TESTS" -test.run '^TestMove_InstalledServer$' -test.v || fail "they are not restored"
running 0.0.1

step "setup leaves a key alone that it did not write"
mkdir "$D/keys"
cp "$CONFIG_DIR/server.crt" "$CONFIG_DIR/server.key" "$D/keys/"
chgrp keenetic-xray "$D/keys/server.key"
sed -e "s#$CONFIG_DIR/server#$D/keys/server#" "$CONFIG_DIR/config.json" >"$D/keys/config.json"
chmod 0600 "$D/keys/config.json"
grep -q "$D/keys/server.key" "$D/keys/config.json" || fail "the test does not test it"
printf '%s\n' 2 1,2 '' | KEENETIC_XRAY_CS_CONFIG=$D/keys/config.json "$BIN" setup
[ "$(stat -c %U:%G "$D/keys/server.key")" = root:keenetic-xray ] || fail "the key has another owner"

step "an update from the button"
release "$V2"
runuser -u keenetic-xray -- touch "$REQUEST"
_n=0
until "$BIN" version | grep -q -F 0.0.2 && [ "$(systemctl is-active "$SVC-update.service")" = inactive ]; do
    _n=$((_n + 1))
    [ "$_n" -lt 60 ] || fail "no update after a minute"
    sleep 1
done
running 0.0.2
[ "$(systemctl show -p Result --value "$SVC-update.service")" = success ] || fail "the update reports a failure"
[ ! -e "$REQUEST" ] || fail "the request is still there"
systemctl is-active --quiet "$SVC-update.path" || fail "nothing waits for the next request"

step "by hand, with a request that nobody took, and twice at once"
systemctl stop "$SVC-update.path"
runuser -u keenetic-xray -- touch "$REQUEST"
runs="$(journalctl -u "$SVC-update.service" | grep -c 'Starting' || true)"
install_server >"$D/other.log" 2>&1 &
other=$!
install_server || fail "the first of two installers"
wait "$other" || { cat "$D/other.log" >&2; fail "the second of two installers"; }
running 0.0.2
systemctl is-active --quiet "$SVC-update.path" || fail "nothing waits for the next request"
[ "$(journalctl -u "$SVC-update.service" | grep -c 'Starting' || true)" = "$runs" ] || fail "the old request has started one more"

step "a version that crashes after some seconds, with a changed unit"
cat >"$D/bad" <<'X'
#!/bin/sh
[ "${1:-}" != version ] || { echo 0.0.3; exit 0; }
sleep 3
exit 1
X
release "$D/bad"
echo '# from the version that crashes' >>"$D/raw/$SVC.service"
install_server && fail "it calls a crashing version good"
sleep 1
running 0.0.2
! grep -q 'version that crashes' "/etc/systemd/system/$SVC.service" || fail "the unit was not rolled back"

step "a download that breaks half way changes nothing"
release "$V1"
rm "$D/raw/control-server-self-update.sh"
before="$(pid)"
install_server && fail "it installs without one of the files"
running 0.0.2
[ "$(pid)" = "$before" ] || fail "the service was restarted"

rm -rf "$D"
echo
echo "all good"
