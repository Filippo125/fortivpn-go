#!/usr/bin/env bash
# Build the native daemon from the verified release archive in a clean tree.
set -euo pipefail
[[ $(uname -s) == Darwin && $# == 2 && $1 == /* && $2 == /* ]] || {
  echo 'Usage: build-embedded-macos.sh /verified/strongswan.tar.bz2 /output/charon' >&2
  exit 2
}
archive=$1
output=$2
scripts=$(cd "$(dirname "$0")" && pwd)
openssl=${OPENSSL_PREFIX:?Set OPENSSL_PREFIX to an OpenSSL 3 build with static libcrypto}
work=$(mktemp -d "$(dirname "$archive")/embedded.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
tar -xjf "$archive" -C "$work" --strip-components=1
"$scripts/patch-ipsec-macos.sh" "$work"
cd "$work"
# Limit -lcrypto to the static archive. MD4 and DES for EAP-MSCHAPv2
# come from strongSwan itself, without the OpenSSL legacy module.
mkdir static
ln -s "$openssl/lib/libcrypto.a" static/libcrypto.a
CPPFLAGS="-I$openssl/include" LDFLAGS="-L$work/static" PYTHON="$(command -v python3)" ./configure \
  --prefix=/var/empty/fortivpn --with-piddir=. \
  --disable-defaults --enable-static --disable-shared --enable-monolithic \
  --enable-charon --enable-ikev2 --enable-vici --enable-kdf --enable-openssl \
  --enable-random --enable-nonce --enable-pem --enable-pkcs1 --enable-pubkey \
  --enable-eap-identity --enable-eap-mschapv2 --enable-md4 --enable-des \
  --enable-socket-default --enable-kernel-pfroute --enable-libipsec --enable-kernel-libipsec
make -j"${JOBS:-6}"
daemon=src/charon/charon
strip -x "$daemon"
codesign --force --sign - "$daemon"
codesign --verify "$daemon"
otool -L "$daemon" > dependencies
cat dependencies
awk 'NR > 1 && $1 !~ /^\/(usr\/lib|System\/Library)\// {exit 1}' dependencies || {
  echo 'Unexpected non-system dependency in embedded charon' >&2
  exit 1
}
install -m 0755 "$daemon" "$output"
