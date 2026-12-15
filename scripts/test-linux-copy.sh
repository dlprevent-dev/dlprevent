#!/usr/bin/env bash
# Disposable VM only. Exercise the full fanotify -> judge -> alert path.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/config.json && ! -e /etc/deelpe/central.json ]]
systemd-detect-virt --vm || mountpoint -q /mnt/lima-cidata
dir=$(mktemp -d /srv/copy.XXXXXXXX)
trap 'rm -f /etc/deelpe/config.json; systemctl restart deelpe; rm -rf "$dir"' EXIT
mkdir "$dir"/{strict,out}
umask 077
for action in quarantine delete exempt bind; do
    exempt='[]'
    mode=$action
    if [[ $action == exempt ]]; then
        exempt='["/usr/bin/cp"]'
        mode=delete
    fi
    if [[ $action == bind ]]; then
        mode=delete
        mkdir -p "$dir/strict/sub"
        mount --bind "$dir/strict/sub" "$dir/out"
        trap 'umount "$dir/out" && rm -rf "$dir"; rm -f /etc/deelpe/config.json; systemctl restart deelpe' EXIT
    fi
    cat > /etc/deelpe/config.json <<JSON
{"strict":[{"path":"$dir/strict","enforce":true,
 "linux_copy":{"action":"$mode","exempt_processes":$exempt}}],"allow_processes":["cp"]}
JSON
    src=$dir/strict/$action
    dst=$dir/out/$action
    head -c 1600000 /dev/urandom > "$src"
    systemctl restart deelpe
    sleep 2
    cp "$src" "$dst"
    sleep 2
    alert=$(grep -F "$dst" /var/lib/deelpe/alerts.jsonl | tail -1)
    echo "$alert"
    case $action in
      quarantine)
        [[ ! -e $dst && $alert == *"copy quarantined"* ]]
        id=$(sed -n 's/.*deelpe restore \([0-9-]*\)).*/\1/p' <<<"$alert")
        deelpe restore "$id"
        cmp "$src" "$dst"
        if deelpe restore "$id"; then exit 1; fi ;;
      delete) [[ ! -e $dst && $alert == *"copy deleted"* ]] ;;
      bind) [[ $alert == *"left in place"* ]]; cmp "$src" "$dir/strict/sub/$action" ;;
      exempt) [[ $alert == *"left in place"* ]]; cmp "$src" "$dst" ;;
    esac
done
