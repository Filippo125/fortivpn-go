#!/usr/bin/env bash
# Package the already tested binary, even if the build was made on another host.
set -euo pipefail

if [[ $# != 1 || ! $1 =~ ^v[0-9][a-zA-Z0-9._+-]*$ ]]; then
  echo 'Usage: scripts/package-release.sh vX.Y.Z' >&2
  exit 2
fi
build=${BUILD_ROOT:-.local/ipsec}
dist=${RELEASE_DIR:-.local/release}
metadata=$(go version -m "$build/fortivpn")
if ! grep -Eq '^[[:space:]]*build[[:space:]]+-tags=fortivpn_embedded$' <<< "$metadata"; then
  echo 'Expected a client built with make macos-ipsec or make linux-ipsec' >&2
  exit 1
fi
os=$(awk '$2 ~ /^GOOS=/ {print substr($2,6)}' <<< "$metadata")
arch=$(awk '$2 ~ /^GOARCH=/ {print substr($2,8)}' <<< "$metadata")
case "${os}_${arch}" in
  darwin_arm64|linux_amd64|linux_arm64) ;;
  *) echo "Unsupported release target: $os/$arch" >&2; exit 1 ;;
esac

name="fortivpn_${1#v}_${os}_${arch}"
mkdir -p "$dist"
stage=$(mktemp -d "$dist/.package.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
test -x "$build/fortivpn"
cp "$build/fortivpn" "$build/THIRD-PARTY.txt" README.md LICENSE "$stage/"
COPYFILE_DISABLE=1 tar -czf "$stage/$name.tar.gz" -C "$stage" fortivpn README.md LICENSE THIRD-PARTY.txt
(cd "$stage" && shasum -a 256 "$name.tar.gz" > "$name.sha256")
mv "$stage/$name.tar.gz" "$stage/$name.sha256" "$dist/"
echo "$dist/$name.tar.gz"
