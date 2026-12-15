#!/usr/bin/env bash
# On a disposable, unenrolled VM, optionally pass a mounted test disk.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/config.json && ! -e /etc/deelpe/central.json ]]
systemd-detect-virt --vm || mountpoint -q /mnt/lima-cidata
dir=$(mktemp -d /srv/moves.XXXXXXXX)
trap 'rm -f /etc/deelpe/config.json; systemctl restart deelpe; rm -rf "$dir"' EXIT
umask 077
mkdir "$dir"/{strict,out}
echo test >"$dir/strict/old"
echo sample >"$dir/strict/sample"
echo "{\"strict\":[{\"path\":\"$dir/strict\",\"enforce\":true,\"linux_copy\":{\"action\":\"delete\"}}]}" >/etc/deelpe/config.json
systemctl restart deelpe
sleep 3
log=/var/lib/deelpe/alerts.jsonl
status=$(deelpe status | grep FAN_RENAME)
echo "$status"
mv "$dir/strict/old" "$dir/out/new"
sleep 2
if [[ $status != *unavailable* ]]; then
    grep -F "$dir/out/new" "$log" | grep 'moved out' | grep -i denied
    [[ $(cat "$dir/out/new") == test ]]
fi
if [[ $# == 1 ]]; then
    mountpoint -q "$1"
    target=$(mktemp -d "$1/deelpe.XXXXXXXX")
    cp "$dir/strict/sample" "$target/renamed"
    sleep 2
    grep -F "$target/renamed" "$log" | grep -F "\"volume\":\"$1\""
    rm -rf "$target"
fi
