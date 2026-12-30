// Package lifetime handles explicit IPsec SA lifetimes in seconds.
package lifetime

import (
	"fmt"
	"math"
)

// Validate reserves at least one second each for rekeying and its margin.
// strongSwan uses 32-bit timers for IKE.
func Validate(seconds int) error {
	if seconds < 2 || int64(seconds) > math.MaxUint32 {
		return fmt.Errorf("must be between 2 and %d seconds", int64(math.MaxUint32))
	}
	return nil
}

// Rekey leaves 10% of the configured lifetime for completing the exchange.
func Rekey(seconds int) int {
	return seconds - max(1, seconds/10)
}
