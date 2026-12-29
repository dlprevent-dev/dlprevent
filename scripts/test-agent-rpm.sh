#!/usr/bin/env bash
# Root on a disposable EL9 VM, two releases of the same agent in ascending order.
set -euo pipefail
[[ $EUID == 0 && $# == 2 && ! -e /usr/bin/deelpe ]]
cd "$(dirname "$0")/.."
dnf install -y "$1"
systemctl is-enabled deelpe
systemctl is-active deelpe
cmp packaging/deelpe.service /usr/lib/systemd/system/deelpe.service
before=$(systemctl show -p MainPID --value deelpe)
dnf upgrade -y "$2"
[[ $(rpm -q deelpe) == "$(rpm -qp "$2")" ]]
systemctl is-active deelpe
[[ $(systemctl show -p MainPID --value deelpe) != "$before" ]]
# After the upgrade: the tests are those of the new release.
bash scripts/test-agent-vm.sh
dnf remove -y deelpe
if systemctl is-active --quiet deelpe; then exit 1; fi
[[ ! -e /usr/bin/deelpe && ! -e /usr/lib/systemd/system/deelpe.service ]]
