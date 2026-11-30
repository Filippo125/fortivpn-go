#!/usr/bin/env bash
set -eo pipefail

platform="$(uname -s)/$(uname -m)"
case "$platform" in
  Darwin/arm64) target=darwin_arm64 ;;
  Linux/x86_64) target=linux_amd64 ;;
  Linux/aarch64|Linux/arm64) target=linux_arm64 ;;
  *) echo "No fortivpn release binary for $platform." >&2; exit 1 ;;
esac

releases=https://github.com/Filippo125/fortivpn-go/releases
fetch() {
  curl --proto '=https' -fsSL "$@"
}

latest_url=$(fetch --head -o /dev/null -w '%{url_effective}' "$releases/latest")
tag=${latest_url#"$releases/tag/"}
if [[ $tag == "$latest_url" || ! $tag =~ ^v[0-9][a-zA-Z0-9._+-]*$ ]]; then
  echo "Could not determine the latest fortivpn release." >&2
  exit 1
fi

install_dir=${INSTALL_DIR:-/usr/local/bin}
[[ $install_dir == /* ]] || install_dir="$PWD/$install_dir"
workdir=$(mktemp -d)
staged_binary=
privilege=()
cleanup() {
  rm -rf "$workdir"
  if [[ -n $staged_binary ]]; then
    "${privilege[@]}" rm -f "$staged_binary"
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cd "$workdir"

package="fortivpn_${tag#v}_$target"
archive="$package.tar.gz"
echo "Downloading fortivpn $tag for $platform..."
fetch -o "$archive" "$releases/download/$tag/$archive"
fetch -o "$package.sha256" "$releases/download/$tag/$package.sha256"

if command -v sha256sum >/dev/null; then
  checksum=$(sha256sum "$archive")
else
  checksum=$(shasum -a 256 "$archive")
fi
if [[ $checksum != "$(cat "$package.sha256")" ]]; then
  echo "SHA-256 verification failed for $archive." >&2
  exit 1
fi
tar -xzf "$archive" fortivpn

if ! mkdir -p "$install_dir" 2>/dev/null || [[ ! -w $install_dir ]]; then
  privilege=(sudo)
  sudo mkdir -p "$install_dir"
fi
if [[ -d $install_dir/fortivpn ]]; then
  echo "Cannot replace directory $install_dir/fortivpn with a binary." >&2
  exit 1
fi
# Stage in the destination directory so the final rename is atomic.
staged_binary=$("${privilege[@]}" mktemp "$install_dir/.fortivpn.XXXXXXXX")
"${privilege[@]}" install -m 0755 fortivpn "$staged_binary"
"${privilege[@]}" mv -f "$staged_binary" "$install_dir/fortivpn"
staged_binary=
echo "Installed fortivpn $tag at $install_dir/fortivpn"
