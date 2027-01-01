#!/bin/sh
# Keenetic's ndm runs every /opt/etc/ndm/netfilter.d/* script whenever it
# rebuilds the firewall, exporting $type (iptables/ip6tables) and $table
# (filter/nat/mangle/raw). When it touches a table this project keeps
# rules in, nudge the daemon to re-assert them right away -- the daemon
# also polls every 2 minutes, but this makes the common "rule vanished
# after a policy edit or a DHCP renew" case self-heal within a second.
#
# Our tables: mangle (l7sni's NFLOG rules and the MSS clamp, both in
# FORWARD), filter (adaptive routing's QUIC REJECT, also FORWARD), nat
# (adaptive routing's REDIRECT in PREROUTING). nat used to be missing
# here, so a nat rebuild left adaptive-routed traffic going direct until
# the next 2-minute poll.

# shellcheck disable=SC2154  # $type / $table are exported by ndm
[ "$type" = "iptables" ] || exit 0
case "$table" in
    filter | mangle | nat) ;;
    *) exit 0 ;;
esac

PIDFILE="${KEENETIC_XRAY_PID_FILE:-/opt/var/run/keenetic-xray.pid}"
[ -f "$PIDFILE" ] || exit 0
# Line 1 is the PID; line 2, when present, is a start-time token the CLI
# uses to spot PID reuse (see writeDaemonPIDFile).
PID='' TOK=''
{ read -r PID; read -r TOK; } 2>/dev/null < "$PIDFILE"
case $PID in '' | *[!0-9]*) exit 0 ;; esac
# The daemon and nobody else. The file outlives a daemon that was killed, its
# number goes to whatever starts next, and a process that does not expect
# SIGUSR1 is ended by it. Same test as the init script's daemon_pid: the name,
# the command, and -- where the file has it -- when the process started
# (/proc/<pid>/stat field 22, the 20th after the name), which a later process
# with the same number does not share. In the shell alone, as there: ndm runs
# this with the firmware's own tools, and a tool that is not among them would
# make the hook say "not the daemon" every time.
read -r COMM 2>/dev/null < "/proc/$PID/comm" || exit 0
[ "$COMM" = keenetic-xray ] || exit 0
tr '\0' '\n' 2>/dev/null < "/proc/$PID/cmdline" | grep -qx daemon || exit 0
if [ -n "$TOK" ]; then
    read -r STAT 2>/dev/null < "/proc/$PID/stat" || exit 0
    # The name may itself hold spaces or ')', hence cutting at the last ") ".
    # shellcheck disable=SC2086 # word-splitting the fields is the point
    set -- ${STAT##*) }
    [ $# -ge 20 ] || exit 0
    shift 19
    [ "$1" = "$TOK" ] || exit 0
fi
kill -USR1 "$PID" 2>/dev/null

exit 0
