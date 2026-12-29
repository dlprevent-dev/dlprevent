#!/usr/bin/env bash
# Who tried to stop or weaken the agent? Run as root on a disposable, unenrolled
# systemd VM with the agent installed, tests what is reported about users
# without root. The central server is played by a protection.json.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/central.json ]]
systemd-detect-virt --vm || mountpoint -q /mnt/lima-cidata
store=/var/lib/deelpe/protection.json
# One alert of a sort per user in ten minutes, so one user per command.
users=(tamper-ann tamper-disable tamper-mask tamper-kill tamper-signal tamper-file tamper-program tamper-look)

unlock() {
    rm -f /run/systemd/system/deelpe.service.d/50-tamper-protection.conf
    systemctl daemon-reload
    systemctl stop deelpe || true
    chattr -i /usr/bin/deelpe /etc/deelpe/*.json /var/lib/deelpe/learned.json \
        /usr/lib/systemd/system/deelpe.service /etc/systemd/system/deelpe.service 2>/dev/null || true
    rm -f "$store"
}
cleanup() {
    unlock
    systemctl start deelpe
    for name in "${users[@]}"; do userdel -r "$name" 2>/dev/null || true; done
    rm -f /etc/sudoers.d/tamper-ann
}
trap cleanup EXIT

for name in "${users[@]}"; do useradd -m -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 "$name"; done
echo 'tamper-ann ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/tamper-ann
uid=$(id -u tamper-ann)
# A sign-in as sshd would make it: with its own loginuid.
as() { # user, command
    bash -c 'echo "$1" >/proc/self/loginuid; exec setpriv --reuid "$1" --regid "$2" --clear-groups "${@:3}"' \
        _ "$(id -u "$1")" "$(id -g "$1")" "${@:2}" >/dev/null 2>&1 || true
}
ann() { as tamper-ann "$@"; }

unlock
code=TEST
echo "{\"protection\":{\"code_sha256\":\"$(printf 'deelpe-release-code:%s' "$code" | sha256sum | cut -d' ' -f1)\"}}" >"$store"
systemctl start deelpe
for _ in $(seq 40); do
    [[ $(systemctl show -p RefuseManualStop deelpe) == *yes ]] && break
    sleep .25
done
systemctl show -p RefuseManualStop deelpe | grep yes
sleep 1 # the watch starts right after the locks

# The service writes the file as soon as there is an event.
events() { python3 -c '
import json, sys
for e in json.load(open(sys.argv[1])).get("events", []): print(e["detail"])' "$store"; }
expect() { # what it is about, how many lines with this text
    local n
    sleep .5
    n=$(events | grep -cF -- "$2" || true)
    if [[ $n != "$3" ]]; then
        echo "FAILED: $1: $n instead of $3 of: $2" >&2
        events >&2
        exit 1
    fi
    echo "ok: $1"
}

for _ in $(seq 50); do ann systemctl --no-ask-password stop deelpe; done
expect "fifty stops are one alert" "tamper-ann (uid $uid) tried to stop the agent" 1
systemctl stop deelpe 2>/dev/null || true
expect "root is not hidden by them" "root (uid 0)" 1
ann deelpe watch remove /srv/secret-name
expect "a user the socket is closed to" "tamper-ann (uid $uid) tried to weaken" 1
expect "the arguments stay on the device" "secret-name" 0
ann sudo deelpe ignore add x.y
expect "sudo names the person" "root (uid 0), signed in as tamper-ann (uid $uid) tried to weaken" 1
ann deelpe status
ann systemctl --user stop deelpe
ann systemctl status deelpe
expect "looking is no attempt" "tried to" 4
systemctl is-active --quiet deelpe

# These work for root, so they only count without.
for command in disable mask kill; do
    as "tamper-$command" systemctl --no-ask-password "$command" deelpe
    expect "$command without root" "tamper-$command (uid $(id -u "tamper-$command")) tried to stop the agent" 1
done
systemctl is-active --quiet deelpe
[[ $(systemctl is-enabled deelpe) == enabled ]]

# What the kernel refuses by itself.
pid=$(systemctl show -p MainPID --value deelpe)
as tamper-look kill -0 "$pid"
as tamper-look find /etc /var/lib -maxdepth 2
as tamper-look cat /root/x
as tamper-look kill -9 1
expect "asking, listing and other files are no attempt" "tamper-look" 0
as tamper-signal kill -9 "$pid"
as tamper-signal python3 -c "import os, signal; signal.pidfd_send_signal(os.pidfd_open($pid), 9)"
expect "a refused kill" "tamper-signal (uid $(id -u tamper-signal)) tried to kill the agent; it was refused: kill, signal 9" 1
as tamper-file sh -c 'cd /etc && cat deelpe/config.json'
expect "a refused read of the configuration" "refused: cat /etc/deelpe/config.json" 1
as tamper-program sh -c 'echo x >> /usr/bin/deelpe'
expect "a refused write to the program" "refused: sh /usr/bin/deelpe" 1
# Without a sign-in, as a web server would.
systemd-run -q --wait --uid=nobody kill "$pid" 2>/dev/null || true
expect "a refused kill by a service account" "nobody (uid $(id -u nobody)) tried to kill the agent" 1
systemctl is-active --quiet deelpe
[[ $pid == "$(systemctl show -p MainPID --value deelpe)" ]]

# A loop ends the watching for a minute, not the audit log.
as tamper-look sh -c 'i=0; while [ $i -lt 3000 ]; do read -r _ < /root/x; i=$((i + 1)); done'
sleep 2
grep -q 'refused calls in a minute' /var/lib/deelpe/agent.log
echo "ok: a loop takes the rules out"
# Ubuntu has no auditctl, but there the agent switched the auditing on itself.
watching() {
    if command -v auditctl >/dev/null; then
        [[ $(auditctl -l | grep -c deelpe-refused) == 5 ]]
    else
        [[ -e /run/deelpe-audit ]]
    fi
}
if watching; then exit 1; fi
for _ in $(seq 70); do
    if watching; then break; fi
    sleep 1
done
watching
echo "ok: the rules are back"
deelpe protection unlock --code "$code"
sleep 3
if watching; then exit 1; fi
echo "ok: the rules are gone after the release"
echo "tamper alerts passed"
