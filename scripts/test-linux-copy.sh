#!/usr/bin/env bash
# Disposable VM only. Exercise the full fanotify -> judge -> alert path.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/config.json && ! -e /etc/deelpe/central.json ]]
systemd-detect-virt --vm || mountpoint -q /mnt/lima-cidata
dir=$(mktemp -d /srv/copy.XXXXXXXX)
user=deelpecopy
cleanup() {
    ! mountpoint -q "$dir/out" || umount "$dir/out"
    rm -f /etc/deelpe/config.json
    systemctl restart deelpe
    userdel -r "$user" 2>/dev/null || true
    rm -rf "$dir"
}
trap cleanup EXIT
mkdir "$dir"/{strict,out}
chmod 755 "$dir" "$dir"/{strict,out}
useradd -m -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 "$user"
home=$(getent passwd "$user" | cut -d: -f6)
echo "home on $(findmnt -no FSTYPE -T "$home"), $(stat -c '%U %a' "$home")"
# A new directory each run: the agent remembers where an earlier copy came from.
home=$home/${dir##*.}
runuser -u "$user" -- mkdir -m 775 "$home"
umask 077
for action in quarantine delete exempt home-off home-quarantine home-delete bind; do
    exempt='[]'
    homes=false
    mode=$action
    out=$dir/out
    as=()
    if [[ $action == home-* ]]; then
        homes=true
        mode=${action#home-}
        out=$home
        as=(runuser -u "$user" --)
    fi
    if [[ $action == home-off ]]; then
        homes=false
        mode=delete
    fi
    if [[ $action == exempt ]]; then
        exempt='["/usr/bin/cp"]'
        mode=delete
    fi
    if [[ $action == bind ]]; then
        mode=delete
        mkdir -p "$dir/strict/sub"
        mount --bind "$dir/strict/sub" "$dir/out"
    fi
    cat > /etc/deelpe/config.json <<JSON
{"strict":[{"path":"$dir/strict","enforce":true,
 "linux_copy":{"action":"$mode","exempt_processes":$exempt,"user_dirs":$homes}}],"allow_processes":["cp"]}
JSON
    src=$dir/strict/$action
    dst=$out/$action
    head -c 1600000 /dev/urandom > "$src"
    chmod 644 "$src"
    systemctl restart deelpe
    sleep 2
    "${as[@]}" cp "$src" "$dst"
    sleep 2
    alert=$(grep -F "$dst" /var/lib/deelpe/alerts.jsonl | tail -1)
    echo "$alert"
    case $action in
      quarantine | home-quarantine)
        [[ ! -e $dst && $alert == *"copy quarantined"* ]]
        id=$(sed -n 's/.*deelpe restore \([0-9-]*\)).*/\1/p' <<<"$alert")
        deelpe restore "$id"
        cmp "$src" "$dst"
        [[ $(stat -c %U "$dst") == "$(stat -c %U "$out")" ]]
        # The label has to be the one a file there gets, or SELinux locks the user out.
        "${as[@]}" cmp "$src" "$dst"
        if command -v matchpathcon >/dev/null; then matchpathcon -V "$dst"; fi
        if deelpe restore "$id"; then exit 1; fi ;;
      delete | home-delete) [[ ! -e $dst && $alert == *"copy deleted"* ]] ;;
      bind) [[ $alert == *"left in place"* ]]; cmp "$src" "$dir/strict/sub/$action" ;;
      exempt | home-off) [[ $alert == *"left in place"* ]]; cmp "$src" "$dst" ;;
    esac
done

# Content rules. The folder's own rule only reports, and `cp` is allowed: what
# happens to the copy depends on what is in it.
umount "$dir/out"
rule() {
    echo "{\"id\":\"$1\",\"name\":\"IDs $1\",\"enabled\":true,\"severity\":\"high\",\"action\":\"$1\",\"patterns\":[{\"builtin\":\"cnic\"}]}"
}
for action in monitor alert block quarantine; do
    cat > /etc/deelpe/config.json <<JSON
{"strict":[{"path":"$dir/strict"}],"allow_processes":["cp"],"content_rules":[$(rule $action)]}
JSON
    src=$dir/strict/content-$action
    dst=$home/content-$action
    echo "Employee 35202-1234567-1, badge 7" > "$src"
    echo "Lunch is at 12:30" > "$src-clean"
    chmod 644 "$src" "$src-clean"
    systemctl restart deelpe
    sleep 2
    runuser -u "$user" -- cp "$src" "$src-clean" "$home/"
    sleep 2
    alert=$(grep -F "copied to $dst\"" /var/lib/deelpe/alerts.jsonl | tail -1 || true)
    echo "content $action: $alert"
    cmp "$src-clean" "$dst-clean"
    ! grep -F "copied to $dst-clean\"" /var/lib/deelpe/alerts.jsonl
    # The number itself is in no alert and no log.
    ! grep -F 1234567 /var/lib/deelpe/alerts.jsonl
    ! journalctl -u deelpe --since -10s | grep -F 1234567
    case $action in
      monitor) [[ -z $alert ]]; cmp "$src" "$dst" ;;
      # Too late to refuse a copy: "block" reports it.
      alert | block) [[ $alert == *"IDs $action"* ]]; cmp "$src" "$dst" ;;
      quarantine)
        [[ ! -e $dst && $alert == *"copy quarantined"* ]]
        deelpe restore "$(sed -n 's/.*deelpe restore \([0-9-]*\)).*/\1/p' <<<"$alert")"
        cmp "$src" "$dst" ;;
    esac
done
# An Office file is read in a second process. The rule is still "quarantine".
src=$dir/strict/content.docx
python3 - "$src" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("[Content_Types].xml", "<Types/>")
    z.writestr("word/document.xml", "<w:document><w:p><w:t>35202-12</w:t><w:t>34567-1</w:t></w:p></w:document>")
PY
chmod 644 "$src"
runuser -u "$user" -- cp "$src" "$home/"
sleep 3
alert=$(grep -F "copied to $home/content.docx\"" /var/lib/deelpe/alerts.jsonl | tail -1 || true)
echo "content docx: $alert"
[[ ! -e $home/content.docx && $alert == *"copy quarantined"* ]]
# That process is the agent and not somebody who reads a protected folder.
! grep -F '"/usr/bin/deelpe' /var/lib/deelpe/alerts.jsonl
! pgrep -f __read-file
echo "content rules passed"
