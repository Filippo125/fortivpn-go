#!/usr/bin/env bash
# Run only on a native CI runner. The integration tests create a temporary
# tunnel interface and (on macOS) a resolver for a random .invalid domain.
set -euo pipefail

[[ $(go env GOOS) == "$1" && $(go env GOARCH) == "$2" ]] || {
  echo "Expected a native $1/$2 runner" >&2
  exit 1
}
case "$1" in
  darwin) make macos-ipsec ;;
  linux) make linux-ipsec ;;
  *) exit 1 ;;
esac

go test -tags fortivpn_embedded -count=1 ./...
go test -tags fortivpn_embedded -c -o .local/ipsec/embedded.test ./internal/ipsec
sudo -n env FORTIVPN_TEST_EMBEDDED=1 .local/ipsec/embedded.test -test.run '^TestEmbeddedCharonVICI$' -test.v
if [[ $1 == darwin ]]; then
  go test -c -o .local/ipsec/dns.test ./internal/vpndns
  sudo -n env FORTIVPN_TEST_DNS=1 .local/ipsec/dns.test -test.run '^TestMacOSSessionResolver$' -test.v
fi
