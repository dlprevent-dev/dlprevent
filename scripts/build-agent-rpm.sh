#!/usr/bin/env bash
# Run on an EL9 builder of the target architecture with rpm-build installed.
# Reuse the extracted agent from build-agent-deb.sh for dashboard SHA parity.
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(uname -m)" in
  x86_64) arch=amd64; machine='Advanced Micro Devices X86-64' ;;
  aarch64) arch=arm64; machine=AArch64 ;;
  *) echo 'Expected x86_64 or aarch64' >&2; exit 1 ;;
esac
bin="dist/deelpe-linux-$arch"
version=$(awk '/^\[workspace.package\]/{p=1} p && /^version = /{gsub(/"/,"",$3); print $3; exit}' Cargo.toml)
release=${1:-1}
[[ $release =~ ^[1-9][0-9]*$ && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
LC_ALL=C readelf -h "$bin" | grep -F "$machine"
[[ $("$bin" --version) == "deelpe $version" ]]
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
mkdir -p "$top/SOURCES"
cp "$bin" "$top/SOURCES/deelpe"
cp packaging/deelpe.service docs/INSTALL.md "$top/SOURCES/"
rpmbuild -bb --define "_topdir $top" --define "agent_version $version" \
    --define "agent_release $release" packaging/deelpe.spec
rpm2cpio "$top"/RPMS/*/deelpe-*.rpm | cpio -i --to-stdout ./usr/bin/deelpe | cmp "$bin" -
cp "$top"/RPMS/*/deelpe-*.rpm dist/
sha256sum "$top"/RPMS/*/deelpe-*.rpm
