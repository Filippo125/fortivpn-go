package vpndns

import (
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/Filippo125/fortivpn-go/internal/network"
)

// Configure is called only after a live session has installed its routes.
func (s Settings) Configure(out io.Writer) func(*network.Config) (func(), error) {
	return func(cfg *network.Config) (func(), error) {
		if s.Mode == "off" {
			fmt.Fprintln(out, "VPN DNS disabled.")
			return nil, nil
		}
		if !supported && (s.Mode == "" || s.Mode == "auto") && len(s.Servers) == 0 && len(s.Domains) == 0 {
			fmt.Fprintln(out, "VPN DNS unavailable in this build. System DNS unchanged.")
			return nil, nil
		}
		rules, err := plan(cfg, s)
		if err != nil {
			return nil, err
		}
		if len(rules) == 0 {
			fmt.Fprintln(out, "System DNS unchanged. No usable DNS servers or split domains. Check dns.servers, dns.domains and dns.mode.")
			return nil, nil
		}
		closeStore, err := install(rules)
		if err != nil {
			return nil, err
		}
		for _, rule := range rules {
			if slices.Contains(rule.Domains, "") {
				fmt.Fprintf(out, "Full DNS via %v\n", rule.Servers)
			} else {
				fmt.Fprintf(out, "Split DNS %v via %v\n", rule.Domains, rule.Servers)
			}
		}
		return sync.OnceFunc(closeStore), nil
	}
}
