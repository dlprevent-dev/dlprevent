#!/usr/bin/env bash
# The open guard's SFTP exception against a real sshd. Root on a disposable,
# unenrolled systemd VM with the agent installed; test-agent-vm.sh runs it.
#
# The clients live in network namespaces of their own: the machine's own
# addresses never count as a client, although they are in the trusted network.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/config.json && ! -e /etc/deelpe/central.json ]]
unit=sshd
systemctl cat sshd.service >/dev/null 2>&1 || unit=ssh
for server in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server; do
    [[ -x $server ]] && break
done
since=$(date '+%H:%M:%S')
dir=$(mktemp -d /srv/deelpe-sftp.XXXXXXXX)
dropin=/etc/ssh/sshd_config.d/00-deelpe-test.conf
cleanup() {
    rm -f "$dropin" /etc/deelpe/config.json
    systemctl restart "$unit" deelpe
    pkill -u guardext || true
    pkill -u guardint || true
    sleep 1
    userdel -rf guardext || true
    userdel -rf guardint || true
    for n in 1 2; do
        ip netns del "guard$n" || true
        ip link del "guardv$n" 2>/dev/null || true
    done
    rm -rf "$dir"
} 2>/dev/null
trap cleanup EXIT

mkdir "$dir/guard"
echo private | tee "$dir/key.ref" > "$dir/guard/key"
chmod 755 "$dir"
chmod 777 "$dir/guard"
ssh-keygen -q -t ed25519 -N '' -f "$dir/id"
for user in guardext guardint; do
    useradd -m -s /bin/bash "$user"
    usermod -p '*' "$user"
    install -d -m700 -o "$user" "/home/$user/.ssh"
    install -m600 -o "$user" "$dir/id.pub" "/home/$user/.ssh/authorized_keys"
    ! command -v restorecon >/dev/null || restorecon -R "/home/$user/.ssh"
done
printf 'Match User guardint\n  ForceCommand internal-sftp\n' > "$dropin"
systemctl restart "$unit"
if systemctl is-active -q firewalld; then firewall-cmd -q --add-service=ssh; fi
# 1 is trusted, 2 is not.
for n in 1 2; do
    ip netns add "guard$n"
    ip link add "guardv$n" type veth peer name eth0 netns "guard$n"
    ip addr add "10.77.$n.1/24" dev "guardv$n"
    ip addr add "fd77:$n::1/64" dev "guardv$n" nodad
    ip link set "guardv$n" up
    ip -n "guard$n" addr add "10.77.$n.7/24" dev eth0
    ip -n "guard$n" addr add "fd77:$n::7/64" dev eth0 nodad
    ip -n "guard$n" link set eth0 up
    ip -n "guard$n" link set lo up
done
sleep 1

opts=(-i "$dir/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o ConnectTimeout=10 -o BatchMode=yes)
# from <namespace> <sftp arguments>: fetch the file, succeed only with its content
from() {
    local n=$1
    shift
    rm -f "$dir/got"
    ip netns exec "guard$n" timeout 30 sftp -q "${opts[@]}" -b - "$@" \
        <<<"get $dir/guard/key $dir/got" >/dev/null 2>&1 && cmp -s "$dir/key.ref" "$dir/got"
}
let_in() { from "$@" || { echo "refused, should pass: $*" >&2; exit 1; }; echo "  passes: $*"; }
kept_out() { ! from "$@" || { echo "passes, should be refused: $*" >&2; exit 1; }; echo "  refused: $*"; }
every() {
    for user in guardext guardint; do
        "$1" "$2" "$user@10.77.$2.1"
        "$1" "$2" "$user@[fd77:$2::1]"
    done
}
faked=(-s "env SSH_CONNECTION='10.77.1.7 1 10.77.1.1 22' $server" guardext@10.77.2.1)

echo "without a guard every way works:"
every let_in 1
every let_in 2
let_in 2 "${faked[@]}"
ip netns exec guard2 ssh "${opts[@]}" -f -N -L 2222:10.77.1.1:22 guardext@10.77.2.1
let_in 2 -P 2222 guardext@127.0.0.1

(
    umask 077
    cat > /etc/deelpe/config.json <<JSON
{"guarded":[{"path":"$dir/guard","processes":[],
 "exceptions":[{"protocol":"sftp","from":["10.77.1.0/24","fd77:1::/64"]}]}]}
JSON
)
systemctl restart deelpe
sleep 3
echo "guarded, SFTP allowed from the network of client 1:"
if cat "$dir/guard/key" 2>/dev/null; then echo "guard not in force" >&2; exit 1; fi
every let_in 1
every kept_out 2
kept_out 2 "${faked[@]}"
# Through the server's own sshd: arrives from 10.77.1.1, inside the network.
kept_out 2 -P 2222 guardext@127.0.0.1
if ip netns exec guard1 ssh "${opts[@]}" guardext@10.77.1.1 cat "$dir/guard/key" 2>/dev/null; then
    echo "cat over ssh passed" >&2
    exit 1
fi
echo "  refused: cat over ssh from client 1"
ip netns exec guard1 sftp -q "${opts[@]}" -b - guardext@10.77.1.1 \
    <<<"put $dir/key.ref $dir/guard/up" >/dev/null
echo "  passes: upload from client 1"
sleep 2
grep -qF "open refused: $dir/guard is guarded, SFTP from 10.77.2.7" /var/lib/deelpe/alerts.jsonl
echo "  the alert names 10.77.2.7"
if command -v ausearch >/dev/null; then
    if ausearch --input-logs -m avc -ts "$since" 2>/dev/null | grep -F 'comm="deelpe"'; then
        echo "SELinux refused the agent something" >&2
        exit 1
    fi
    echo "  no SELinux denial ($(getenforce))"
fi

# A temporary permission for client 2, next to the exception for client 1.
until=$(date -u -d '+60 seconds' '+%Y-%m-%dT%H:%M:%SZ')
cp /etc/deelpe/config.json "$dir/without-grant.json"
sed -i "s|\"exceptions\":|\"grants\":[{\"path\":\"\",\"to\":[\"10.77.2.7\",\"fd77:2::7\"],\"until\":\"$until\"}],&|" /etc/deelpe/config.json
systemctl restart deelpe
sleep 3
echo "guarded, client 2 allowed until $until:"
every let_in 1
every let_in 2
if ip netns exec guard2 ssh "${opts[@]}" guardext@10.77.2.1 cat "$dir/guard/key" 2>/dev/null; then
    echo "cat over ssh passed" >&2
    exit 1
fi
echo "  refused: cat over ssh from client 2"
while (($(date +%s) <= $(date -d "$until" +%s))); do sleep 1; done
echo "the permission has ended, without a restart:"
every let_in 1
every kept_out 2
cp "$dir/without-grant.json" /etc/deelpe/config.json

# From client 1 or 2: a command on the server, as guardext over ssh.
over_ssh() { local n=$1; shift; ip netns exec "guard$n" timeout 30 ssh "${opts[@]}" "guardext@10.77.$n.1" "$@" 2>/dev/null; }
sed -i 's/"protocol":"sftp"/"protocol":"ssh"/' /etc/deelpe/config.json
systemctl restart deelpe
sleep 3
echo "guarded, every program over SSH allowed from the network of client 1:"
every let_in 1
every kept_out 2
kept_out 2 "${faked[@]}"
kept_out 2 -P 2222 guardext@127.0.0.1
over_ssh 1 cat "$dir/guard/key" | cmp - "$dir/key.ref"
over_ssh 1 "bash -c 'bash -c \"cat $dir/guard/key; true\"; true'" | cmp - "$dir/key.ref"
echo "  passes: cat over ssh from client 1, also below two shells"
refused_over_ssh() {
    if over_ssh "$@" | grep -q private; then echo "passes, should be refused: $*" >&2; exit 1; fi
    echo "  refused: client $*"
}
refused_over_ssh 2 cat "$dir/guard/key"
refused_over_ssh 2 "SSH_CONNECTION='10.77.1.7 1 10.77.1.1 22' cat $dir/guard/key"
# Detached: no longer below the session, whoever started it.
over_ssh 1 "setsid -f sh -c 'sleep 1; cat $dir/guard/key > /tmp/guard-detached.$$'" || true
sleep 3
if grep -qs private "/tmp/guard-detached.$$"; then echo "a detached program passed" >&2; exit 1; fi
rm -f "/tmp/guard-detached.$$"
echo "  refused: a program that left the session"
if cat "$dir/guard/key" 2>/dev/null; then echo "the console passed" >&2; exit 1; fi
echo "  refused: the console"
# A move ends at once. It must not be undone for a client who may do it.
mkdir -m777 "$dir/out"
over_ssh 1 "cd $dir/guard && for i in \$(seq 20); do echo private > m\$i; mv m\$i ../out/; done"
sleep 2
echo "  moved out by client 1 and left there: $(ls "$dir/out" | wc -l) of 20"
[[ $(ls "$dir/out" | wc -l) == 20 ]]
rm -rf "$dir/out"/*
over_ssh 2 "mv $dir/guard/up $dir/out/" || true
sleep 1
[[ -z $(ls "$dir/out") && -e $dir/guard/up ]]
echo "  moved back: client 2"
grep -qF "open refused: $dir/guard is guarded, SSH from 10.77.2.7" /var/lib/deelpe/alerts.jsonl
echo "  the alert names SSH from 10.77.2.7"
echo "open guard SFTP and SSH exceptions passed"
