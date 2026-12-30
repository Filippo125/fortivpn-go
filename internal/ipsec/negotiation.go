package ipsec

import (
	"fmt"
	"iter"
	"net/netip"
	"regexp"
	"strings"

	"github.com/strongswan/govici/vici"
)

// initiate covers IKE, authentication and the CHILD_SA. Its final VICI reply
// usually only says "establishing CHILD_SA failed". Read the scoped events
// on the same connection. Never print raw logs: they may include identities,
// server-provided strings or credentials.
func initiationResult(events iter.Seq2[*vici.Message, error]) error {
	var stage, reason string
	var retrying bool
	for event, err := range events {
		if err != nil {
			if event != nil && text(event, "success") == "no" {
				summary := "strongSwan could not establish CHILD_SA"
				if strings.Contains(text(event, "errmsg"), "not established after") {
					summary = "strongSwan timed out establishing CHILD_SA"
				}
				err = redactedError{cause: err, text: summary}
			}
			if stage == "" && reason == "" && !retrying {
				return err
			}
			if stage == "" {
				stage = "IPsec"
			}
			if reason == "" && retrying {
				reason = "request retransmitted without a reply"
			}
			if reason != "" {
				return fmt.Errorf("%s: %s (%w)", stage, reason, err)
			}
			return fmt.Errorf("last exchange: %s: %w", stage, err)
		}
		line := text(event, "msg")
		switch {
		case strings.HasPrefix(line, "generating IKE_SA_INIT "), strings.HasPrefix(line, "parsed IKE_SA_INIT "):
			stage = "IKE_SA_INIT"
		case strings.HasPrefix(line, "generating IKE_AUTH "), strings.HasPrefix(line, "parsed IKE_AUTH "):
			stage = "IKE_AUTH"
		case strings.HasPrefix(line, "generating CREATE_CHILD_SA "), strings.HasPrefix(line, "parsed CREATE_CHILD_SA "):
			stage = "CREATE_CHILD_SA"
		case strings.HasPrefix(line, "IKE_SA ") && strings.Contains(line, " established between "):
			stage = "CHILD_SA"
		case strings.HasPrefix(line, "retransmit "):
			retrying = true
		}
		if strings.HasPrefix(line, "parsed ") {
			retrying = false
		}
		// Prefer a specific local failure to a later generic failure or
		// the informational notification we send while tearing down.
		if reason == "" {
			reason = negotiationReason(line)
		}
	}
	// govici yields an error for a negative final reply, and no final
	// message on success. Intermediate events alone do not imply failure.
	return nil
}

func negotiationReason(line string) string {
	switch {
	case strings.HasPrefix(line, "received NO_PROPOSAL_CHOSEN notify"):
		return "NO_PROPOSAL_CHOSEN: gateway rejected the proposal"
	case strings.HasPrefix(line, "received AUTHENTICATION_FAILED notify"):
		return "AUTHENTICATION_FAILED: gateway rejected authentication"
	case strings.HasPrefix(line, "received TS_UNACCEPTABLE notify"), strings.HasPrefix(line, "no acceptable traffic selectors"):
		return "no acceptable traffic selectors (TS_UNACCEPTABLE)"
	case strings.HasPrefix(line, "received INTERNAL_ADDRESS_FAILURE notify"):
		return "INTERNAL_ADDRESS_FAILURE: gateway could not assign a virtual address"
	case strings.HasPrefix(line, "received FAILED_CP_REQUIRED notify"):
		return "FAILED_CP_REQUIRED: gateway requires a configuration payload"
	case strings.HasPrefix(line, "constraint check failed: identity "), strings.HasPrefix(line, "received IDr "):
		return "gateway identity mismatch: verify remote_id against the FortiGate IKE identity"
	case strings.HasPrefix(line, "no shared key found for "):
		if id := presentedGatewayID(line); id != "" {
			return fmt.Sprintf("no PSK for the presented identities (unverified gateway IDr %q). Confirm remote_id with the FortiGate administrator", id)
		}
		return "no PSK for the presented identities: check remote_id and PSK binding"
	case strings.HasPrefix(line, "tried ") && strings.HasSuffix(line, "MAC mismatched"):
		return "gateway authentication failed: PSK MAC mismatch"
	case strings.HasPrefix(line, "no EAP key found"):
		return "no EAP secret for the requested identity"
	case strings.HasPrefix(line, "EAP method not supported"), strings.Contains(line, "sending EAP_NAK"):
		return "unsupported EAP method"
	case strings.HasPrefix(line, "EAP-MS-CHAPv2 failed,"), strings.HasPrefix(line, "EAP-MS-CHAPv2 generating NT-Response failed"):
		return "local EAP-MSCHAPv2 processing failed"
	case strings.HasPrefix(line, "EAP-MS-CHAPv2 failed with error "):
		// Only report known error names, never the trailing server text.
		code, _, _ := strings.Cut(strings.TrimPrefix(line, "EAP-MS-CHAPv2 failed with error "), ":")
		switch code {
		case "ERROR_RESTRICTED_LOGON_HOURS", "ERROR_ACCT_DISABLED", "ERROR_PASSWD_EXPIRED",
			"ERROR_NO_DIALIN_PERMISSION", "ERROR_AUTHENTICATION_FAILURE", "ERROR_CHANGING_PASSWORD":
			return "EAP authentication failed: gateway returned MSCHAPv2 " + code
		}
		return "EAP authentication failed: gateway rejected MSCHAPv2"
	case strings.HasPrefix(line, "EAP-MS-CHAPv2 verification failed"):
		return "EAP authentication failed: could not verify the MSCHAPv2 server response"
	case strings.HasPrefix(line, "received EAP_FAILURE"), strings.Contains(line, "EAP authentication failed"):
		return "EAP authentication failed: gateway sent EAP_FAILURE"
	case strings.HasPrefix(line, "no acceptable proposal"), strings.HasPrefix(line, "received proposals unacceptable"),
		strings.HasPrefix(line, "peers proposal selection invalid"):
		return "no compatible proposal"
	case strings.HasPrefix(line, "configured DH group "), strings.HasPrefix(line, "requested DH group "),
		strings.HasPrefix(line, "peer DH group selection invalid"), strings.HasPrefix(line, "creating KE payload failed"):
		return "key exchange failed: check the DH group"
	case strings.HasPrefix(line, "unable to install ") && strings.Contains(line, "IPsec"):
		return "local IPsec SA or policy installation failed"
	case strings.HasPrefix(line, "establishing IKE_SA failed, peer not responding"):
		return "gateway did not respond"
	}
	return ""
}

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// charon's IKEv2 PSK verifier prints my_id first, then other_id. This
// diagnostic is unauthenticated. Never feed it back into peer selection.
func presentedGatewayID(line string) string {
	pair, ok := strings.CutPrefix(line, "no shared key found for '")
	if !ok || !strings.HasSuffix(pair, "'") {
		return ""
	}
	local, peer, ok := strings.Cut(pair[:len(pair)-1], "' - '")
	if !ok || strings.Contains(local, "'") || strings.EqualFold(local, peer) {
		return ""
	}
	if ip, err := netip.ParseAddr(peer); err == nil && ip.Zone() == "" {
		return ip.String()
	}
	if len(peer) > 253 || !strings.Contains(peer, ".") {
		return ""
	}
	for _, label := range strings.Split(peer, ".") {
		if !dnsLabel.MatchString(label) {
			return ""
		}
	}
	return peer
}
