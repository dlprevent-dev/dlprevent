#!/usr/bin/env bash
# Run as root on a disposable, unenrolled systemd VM after installation.
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/deelpe/config.json && ! -e /etc/deelpe/central.json ]]
systemd-detect-virt --vm || mountpoint -q /mnt/lima-cidata
. /etc/os-release
echo "$PRETTY_NAME $(uname -rm) $(getconf GNU_LIBC_VERSION)"
if [[ -f /etc/redhat-release ]]; then
    getenforce
    [[ $(getenforce) == Enforcing ]]
fi
systemctl is-active deelpe
deelpe --version
bash "$(dirname "$0")/test-guard-sftp.sh"
dir=$(mktemp -d /srv/deelpe.XXXXXXXX)
mkdir "$dir"/{strict,out,guard}
echo example > "$dir/strict/sample"
echo private > "$dir/guard/key"
ip addr add 192.0.2.82/32 dev lo
cleanup() {
    ip addr del 192.0.2.82/32 dev lo
    rm -f /etc/deelpe/config.json
    systemctl restart deelpe
    rm -rf "$dir"
}
trap cleanup EXIT
umask 077
cat >/etc/deelpe/config.json <<JSON
{"watched":["$dir/strict"],"strict":[{"path":"$dir/strict","enforce":true}],
 "guarded":[{"path":"$dir/guard","processes":[]}]}
JSON
systemctl restart deelpe
sleep 2
deelpe status
python3 - "$dir" <<'PY'
import errno, pathlib, socket, sys, time
base = pathlib.Path(sys.argv[1])
try:
    (base / 'guard/key').read_bytes()
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), e
    print("open guard passed")
else:
    raise AssertionError("guard allowed open")
with socket.socket() as listener:
    listener.bind(('192.0.2.82', 0))
    listener.listen()
    addr = listener.getsockname()
    socket.create_connection(addr, 2).close()
    listener.accept()[0].close()
    (base / 'strict/sample').read_bytes()
    for _ in range(50):
        if 'deelpe-cage' in pathlib.Path('/proc/self/cgroup').read_text():
            break
        time.sleep(.1)
    else:
        raise AssertionError("reader never caged")
    try:
        socket.create_connection(addr, 2).close()
    except ConnectionRefusedError:
        print("network cage passed")
    else:
        raise AssertionError("cage allowed connection")
PY
cp "$dir/strict/sample" "$dir/out/"
sleep 2
grep -F "$dir/out" /var/lib/deelpe/alerts.jsonl | grep -i denied
cmp "$dir/strict/sample" "$dir/out/sample"
echo "detection and report-only copy passed"
