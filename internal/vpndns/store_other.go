//go:build !darwin || !cgo

package vpndns

import (
	"errors"

	"github.com/Filippo125/fortivpn-go/internal/network"
)

const supported = false

func install([]network.DNSRule) (func(), error) {
	return nil, errors.New("VPN DNS requires macOS and a client built with CGO_ENABLED=1")
}
