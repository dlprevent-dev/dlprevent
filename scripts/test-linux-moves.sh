#!/usr/bin/env bash
# On a disposable, unenrolled VM, optionally pass a mounted test disk.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/config.json && ! -e /etc/deelpe/central.json ]]
systemd-detect-virt --vm || mountpoint -q /mnt/lima-cidata
dir=$(mktemp -d /srv/moves.XXXXXXXX)
user=deelpe-moves
trap 'rm -f /etc/deelpe/config.json; systemctl restart deelpe; umount "$dir/disk" || true; rm -rf "$dir"; userdel -r "$user" 2>/dev/null || true' EXIT
useradd -m "$user"
home=$(getent passwd "$user" | cut -d: -f6)
umask 022
chmod 755 "$dir"
mkdir "$dir"/{strict,homes,guard,out,disk}
mount -t tmpfs -o mode=755 none "$dir/disk"
log=/var/lib/deelpe/alerts.jsonl
as_user() { setpriv --reuid "$user" --regid "$user" --clear-groups "$@"; }
fail() { echo "FAILED: $*" >&2; tail -5 "$log" >&2; exit 1; }
# Something that takes a moment, up to five seconds.
soon() { for _ in $(seq 50); do "$@" 2>/dev/null && return; sleep .1; done; fail "$@"; }
logged() { grep -F -- "$1" "$log" | grep -qF -- "$2"; }

for f in old sample stays; do echo "$f" >"$dir/strict/$f"; done
mkdir "$dir/strict/sub"
echo inside >"$dir/strict/sub/file"
echo home >"$dir/homes/file"
for f in key other; do echo "$f" >"$dir/guard/$f"; done
chown -R "$user:$user" "$dir"/{strict,homes,guard}
cat >/etc/deelpe/config.json <<JSON
{"strict":[
  {"path":"$dir/strict","enforce":true,"linux_copy":{"action":"delete"}},
  {"path":"$dir/homes","enforce":true,"linux_copy":{"action":"quarantine","user_dirs":true}}],
 "guarded":[{"path":"$dir/guard","processes":[]}]}
JSON
systemctl restart deelpe
sleep 3
status=$(deelpe status | grep FAN_RENAME)
echo "$status"
if [[ $status != *unavailable* ]]; then
    mv "$dir/strict/old" "$dir/out/new"
    soon test -e "$dir/strict/old"
    [[ $(cat "$dir/strict/old") == old && ! -e "$dir/out/new" ]] || fail "not moved back"
    soon logged "$dir/out/new" "moved back"
    grep -F "$dir/out/new" "$log" | grep 'moved out' | grep -qi denied
    echo "ok: moved back, under a delete rule too"

    mv "$dir/strict/sub" "$dir/out/sub"
    soon test -e "$dir/strict/sub/file"
    [[ ! -e "$dir/out/sub" ]] || fail "folder still outside"
    echo "ok: a whole folder"

    # To another filesystem it is a copy and a removal: the copy is the only one.
    for n in $(seq 20); do echo "$n" >"$dir/strict/disk$n"; done
    for n in $(seq 20); do mv "$dir/strict/disk$n" "$dir/disk/"; done
    sleep 3
    kept=0
    for n in $(seq 20); do
        if [[ -e "$dir/disk/disk$n" ]] || grep -qlF "$dir/disk/disk$n\"" /var/lib/deelpe/quarantine/*/record.json; then
            kept=$((kept + 1))
        fi
    done
    [[ $kept == 20 ]] || fail "$((20 - kept)) of 20 files lost on the way to another filesystem"
    outside=$(find "$dir/disk" -type f | wc -l)
    [[ $outside == 0 ]] || fail "$outside of 20 files still on the other filesystem"
    echo "ok: to another filesystem: quarantined, nothing lost"

    as_user mv "$dir/strict/stays" "$home/stays"
    soon logged "$home/stays" "does not include home directories"
    [[ -e "$home/stays" ]] || fail "acted in a home without being told to"
    as_user mv "$dir/homes/file" "$home/file"
    soon test -e "$dir/homes/file"
    [[ $(stat -c %U "$dir/homes/file") == "$user" ]] || fail "owner changed"
    echo "ok: homes only if the rule includes them"

    as_user cat "$dir/guard/key" 2>/dev/null && fail "guard allowed an open"
    as_user mv "$dir/guard/key" "$home/key"
    soon test -e "$dir/guard/key"
    [[ ! -e "$home/key" ]] || fail "guarded file still outside"
    soon logged "$home/key" "is guarded"
    as_user mv "$dir/guard/other" "$dir/guard/renamed"
    sleep 1
    [[ -e "$dir/guard/renamed" ]] || fail "a rename inside the guarded folder was undone"
    echo "ok: out of a guarded folder"
fi
if [[ $# == 1 ]]; then
    mountpoint -q "$1"
    target=$(mktemp -d "$1/deelpe.XXXXXXXX")
    cp "$dir/strict/sample" "$target/renamed"
    sleep 2
    grep -F "$target/renamed" "$log" | grep -F "\"volume\":\"$1\""
    rm -rf "$target"
fi
echo "moves passed"
