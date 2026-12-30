package ipsec

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/strongswan/govici/vici"
)

func TestInitiationDiagnostics(t *testing.T) {
	for _, tt := range []struct {
		name, exchange, log, want string
	}{
		{"IKE proposal", "IKE_SA_INIT", "received NO_PROPOSAL_CHOSEN notify error", "NO_PROPOSAL_CHOSEN"},
		{"ESP proposal", "CREATE_CHILD_SA", "received NO_PROPOSAL_CHOSEN notify, no CHILD_SA built", "NO_PROPOSAL_CHOSEN"},
		{"authentication", "IKE_AUTH", "received AUTHENTICATION_FAILED notify error", "AUTHENTICATION_FAILED"},
		{"identity", "IKE_AUTH", "constraint check failed: identity 'private' required, not matched by 'private'", "remote_id"},
		{"no key", "IKE_AUTH", "no shared key found for 'private' - 'private'", "no PSK"},
		{"MAC", "IKE_AUTH", "tried 1 shared key for 'private' - 'private', but MAC mismatched", "PSK MAC mismatch"},
		{"EAP", "IKE_AUTH", "EAP-MS-CHAPv2 failed with error ERROR_AUTHENTICATION_FAILURE: 'private'", "MSCHAPv2 ERROR_AUTHENTICATION_FAILURE"},
		{"EAP unknown", "IKE_AUTH", "EAP-MS-CHAPv2 failed with error private: 'private'", "gateway rejected MSCHAPv2"},
		{"EAP verification", "IKE_AUTH", "EAP-MS-CHAPv2 verification failed", "verify the MSCHAPv2 server response"},
		{"EAP failure", "IKE_AUTH", "received EAP_FAILURE, EAP authentication failed", "gateway sent EAP_FAILURE"},
		{"selectors", "IKE_AUTH", "received TS_UNACCEPTABLE notify, no CHILD_SA built", "TS_UNACCEPTABLE"},
		{"address", "IKE_AUTH", "received INTERNAL_ADDRESS_FAILURE notify, no CHILD_SA built", "INTERNAL_ADDRESS_FAILURE"},
		{"local policy", "CREATE_CHILD_SA", "unable to install IPsec policies (SPD) in kernel", "policy installation failed"},
		{"unknown", "IKE_AUTH", "unknown response containing private", "last exchange"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			failure := msg(map[string]any{"success": "no", "errmsg": "establishing CHILD_SA 'private' failed"})
			cause := failure.Err()
			err := initiationResult(func(yield func(*vici.Message, error) bool) {
				for _, line := range []string{"retransmit 1 of request with message ID 0", "parsed " + tt.exchange + " response 1 [ private ]", tt.log, "generating INFORMATIONAL request 2 [ N(AUTH_FAILED) ]"} {
					if !yield(msg(map[string]any{"msg": line}), nil) {
						return
					}
				}
				yield(failure, cause)
			})
			if !errors.Is(err, cause) || !strings.Contains(err.Error(), tt.exchange) || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("diagnostic: %v", err)
			}
		})
	}
}

func TestInitiationTimeoutAndSuccess(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		err := initiationResult(func(yield func(*vici.Message, error) bool) {
			yield(msg(map[string]any{"msg": "generating IKE_SA_INIT request 0 [ SA KE ]"}), nil)
			yield(msg(map[string]any{"msg": "retransmit 1 of request with message ID 0"}), nil)
			if timeout {
				yield(nil, context.DeadlineExceeded)
			}
		})
		if timeout {
			if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "retransmitted") {
				t.Fatalf("timeout: %v", err)
			}
		} else if err != nil {
			t.Fatalf("intermediate log caused failure: %v", err)
		}
	}
}

func TestPresentedGatewayID(t *testing.T) {
	for _, tt := range []struct{ line, want string }{
		{"no shared key found for 'private@example.test' - '192.0.2.10'", "192.0.2.10"},
		{"no shared key found for 'local' - 'gw-1.example.test'", "gw-1.example.test"},
		{"no shared key found for 'private.example.test' - 'private.example.test'", ""},
		{"no shared key found for 'local' - 'employee@example.test'", ""},
		{"no shared key found for 'local' - 'peer.example.test\nextra'", ""},
		{"no shared key found for 'local' - 'peer.example.test' - 'other.example.test'", ""},
		{"no shared key found for 'local' - 'fe80::1%en0'", ""},
		{"no shared key found for 'local' - 'token'", ""},
		{"no shared key found for 'local' - '192.0.2.1", ""},
		{"no shared key found for '", ""},
	} {
		if got := presentedGatewayID(tt.line); got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.line, got, tt.want)
		}
	}
	reason := negotiationReason("no shared key found for 'private@example.test' - '192.0.2.10'")
	if !strings.Contains(reason, "unverified gateway IDr \"192.0.2.10\"") || strings.Contains(reason, "private") {
		t.Errorf("unexpected diagnostic: %s", reason)
	}
}
