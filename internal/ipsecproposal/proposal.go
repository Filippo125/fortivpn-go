// Package ipsecproposal validates the syntax of strongSwan proposal lists.
package ipsecproposal

import (
	"fmt"
	"regexp"
)

var syntax = regexp.MustCompile(`^[a-z0-9_]+(-[a-z0-9_]+)*$`)

// Validate checks list structure. Algorithm names, combinations and runtime
// plugin availability are validated by strongSwan when loading the connection.
// An empty list retains the application's existing default proposal.
func Validate(proposals []string) error {
	if len(proposals) > 32 {
		return fmt.Errorf("at most 32 proposals are allowed")
	}
	for _, proposal := range proposals {
		if len(proposal) > 1024 || !syntax.MatchString(proposal) {
			return fmt.Errorf("invalid proposal %q: use dash-separated strongSwan algorithm keywords", proposal)
		}
	}
	return nil
}

// Effective returns an independent list with the legacy default if unset.
func Effective(proposals []string) []string {
	if len(proposals) == 0 {
		return []string{"aes256-sha256-modp2048"}
	}
	return append([]string(nil), proposals...)
}
