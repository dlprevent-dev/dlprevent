#!/usr/bin/env bash
# Hard links out of a guarded folder. Root on a disposable, unenrolled systemd
# VM with the agent installed. Takes 70 seconds: two sweeps of the guard.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/config.json && ! -e /etc/deelpe/central.json ]]
dir=$(mktemp -d /srv/deelpe-links.XXXXXXXX)
cleanup() {
    rm -f /etc/deelpe/config.json
    systemctl restart deelpe
    rm -rf "$dir"
}
trap cleanup EXIT
mkdir -p "$dir/guard/sub" "$dir/out"
chmod 755 "$dir"
for f in key before sub/deep slow; do echo private > "$dir/guard/$f"; done
echo public > "$dir/out/own"
chown -R nobody "$dir/guard" "$dir/out"
as_user() { runuser -u nobody -- "$@"; }
refused() { if as_user cat "$1" 2>/dev/null; then echo "opens, should be refused: $1" >&2; exit 1; fi; echo "  refused: ${1#"$dir"/}"; }
opens() { as_user cat "$1" >/dev/null; echo "  opens: ${1#"$dir"/}"; }

as_user ln "$dir/guard/before" "$dir/out/before"
echo "without a guard:"
opens "$dir/out/before"

(umask 077; echo "{\"guarded\":[{\"path\":\"$dir/guard\",\"processes\":[]}]}" > /etc/deelpe/config.json)
systemctl restart deelpe
sleep 3
echo "guarded:"
refused "$dir/guard/key"
refused "$dir/out/before"
as_user ln "$dir/guard/key" "$dir/out/key"
as_user ln "$dir/guard/sub/deep" "$dir/out/deep"
sleep 0.2
refused "$dir/out/key"
refused "$dir/out/deep"
as_user ln "$dir/out/own" "$dir/out/own2"
sleep 0.2
opens "$dir/out/own2"
# Linking and deleting the guarded name is a slow move.
as_user ln "$dir/guard/slow" "$dir/out/slow"
as_user rm "$dir/guard/slow"
sleep 35
refused "$dir/out/slow"
grep -qF "open refused through the hard link $dir/out/key: $dir/guard is guarded" /var/lib/deelpe/alerts.jsonl
echo "  the alert names the link"
got=0
for i in $(seq 20); do
    as_user sh -c "ln $dir/guard/before $dir/out/r$i && cat $dir/out/r$i" >/dev/null 2>&1 && got=$((got + 1))
done
echo "  read in the same moment as a further link: $got of 20"
got=0
for i in $(seq 20); do echo private > "$dir/out/f$i"; mv "$dir/out/f$i" "$dir/guard/f$i"; done
sleep 32
for i in $(seq 20); do
    as_user sh -c "ln $dir/guard/f$i $dir/out/f$i && cat $dir/out/f$i" >/dev/null 2>&1 && got=$((got + 1))
done
echo "  read in the same moment as the first link: $got of 20"

rm /etc/deelpe/config.json
systemctl restart deelpe
sleep 3
echo "guard removed:"
opens "$dir/out/key"
echo "open guard hard links passed"
