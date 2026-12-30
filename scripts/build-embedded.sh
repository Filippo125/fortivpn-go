#!/usr/bin/env bash
# Build the native daemon from the verified release archive in a clean tree.
set -euo pipefail
[[ $# == 2 && $1 == /* && $2 == /* ]] || {
  echo 'Usage: build-embedded.sh /verified/strongswan.tar.bz2 /output/charon' >&2
  exit 2
}
archive=$1
output=$2
scripts=$(cd "$(dirname "$0")" && pwd)
openssl=${OPENSSL_PREFIX:?Set OPENSSL_PREFIX to an OpenSSL 3 build with static libcrypto}
work=$(mktemp -d "$(dirname "$archive")/embedded.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
tar -xjf "$archive" -C "$work" --strip-components=1
case $(uname -s) in
  Darwin)
    "$scripts/patch-ipsec-macos.sh" "$work"
    kernel=--enable-kernel-pfroute
    crypto="$openssl/lib/libcrypto.a"
    ;;
  Linux)
    # The utun and PF_ROUTE patches are specific to Darwin.
    patch --batch --forward -p1 -d "$work" < "$scripts/../patches/strongswan/0006-ikev2-dns-vici.patch"
    patch --batch --forward -p1 -d "$work" < "$scripts/../patches/strongswan/0007-linux-preserve-xfrm-timeout.patch"
    kernel=--enable-kernel-netlink
    crypto=${LIBCRYPTO_ARCHIVE:?Set LIBCRYPTO_ARCHIVE to the native libcrypto.a}
    ;;
  *) echo 'Unsupported build platform' >&2; exit 1 ;;
esac
cd "$work"
# Limit -lcrypto to the static archive. MD4 and DES for EAP-MSCHAPv2
# come from strongSwan itself, without the OpenSSL legacy module.
mkdir static
ln -s "$crypto" static/libcrypto.a
CPPFLAGS="-I$openssl/include" LDFLAGS="-L$work/static" PYTHON="$(command -v python3)" ./configure \
  --prefix=/var/empty/fortivpn --with-piddir=. \
  --disable-defaults --enable-static --disable-shared --enable-monolithic \
  --enable-charon --enable-ikev2 --enable-vici --enable-kdf --enable-openssl \
  --enable-random --enable-nonce --enable-pem --enable-pkcs1 --enable-pubkey \
  --enable-eap-identity --enable-eap-mschapv2 --enable-md4 --enable-des \
  --enable-socket-default "$kernel" --enable-libipsec --enable-kernel-libipsec
make -j"${JOBS:-6}"
daemon=src/charon/charon
if [[ $(uname -s) == Linux ]]; then
  strip --strip-unneeded "$daemon"
  # Allow glibc and its system libraries only, never shared plugins or OpenSSL.
  readelf -d "$daemon" > dependencies
  awk '/NEEDED/ && $NF !~ /^\[(lib(c|m|pthread|dl|rt)|ld-linux-(aarch64|x86-64))\.so\.[0-9]+\]$/ {print; exit 1}' dependencies || {
    echo 'Unexpected shared dependency in embedded charon' >&2
    exit 1
  }
  install -m 0755 "$daemon" "$output"
  exit 0
fi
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
