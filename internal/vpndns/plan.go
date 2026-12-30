// Package vpndns resolves FortiGate DNS policy and owns temporary OS resolvers.
package vpndns

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Filippo125/fortivpn-go/internal/network"
)

type Settings struct {
	Mode    string       `yaml:"mode,omitempty" json:"mode,omitempty"`
	Servers []netip.Addr `yaml:"servers,omitempty" json:"servers,omitempty"`
	Domains []string     `yaml:"domains,omitempty" json:"domains,omitempty"`
}

func (s Settings) Validate() error {
	switch s.Mode {
	case "", "auto", "full", "split", "off":
	default:
		return errors.New("dns.mode must be auto, full, split or off")
	}
	for _, a := range s.Servers {
		if !validServer(a) {
			return fmt.Errorf("invalid dns.servers address %s", a)
		}
	}
	for _, d := range s.Domains {
		if domain(d) == "" {
			return fmt.Errorf("invalid dns.domains suffix %q", d)
		}
	}
	return nil
}

func validServer(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == ""
}

// Only the full mode may introduce the empty catch-all match.
func domain(raw string) string {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "."), "."))
	if len(d) > 253 {
		return ""
	}
	for _, label := range strings.Split(d, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return ""
			}
		}
	}
	return d
}

func available(cfg *network.Config, addrs []netip.Addr) []netip.Addr {
	var result []netip.Addr
	for _, a := range addrs {
		if validServer(a) && ((a.Is4() && cfg.IPv4 != nil) || (a.Is6() && cfg.IPv6 != nil)) && !slices.Contains(result, a) {
			result = append(result, a)
		}
	}
	return result
}

// plan gives explicit split mappings precedence over general search suffixes.
func plan(cfg *network.Config, s Settings) ([]network.DNSRule, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.Mode == "off" {
		return nil, nil
	}
	servers, domains, rules := cfg.DNS, cfg.Domains, cfg.SplitDNS
	if len(s.Servers) > 0 {
		servers = s.Servers
	}
	if len(s.Domains) > 0 {
		domains = s.Domains
		rules = nil
	}
	auto := s.Mode == "" || s.Mode == "auto"
	full := s.Mode == "full" || auto && len(rules) == 0 && len(s.Domains) == 0 && cfg.HasDefaultRoute()
	base := available(cfg, servers)
	if len(s.Servers) > 0 && len(base) == 0 {
		return nil, errors.New("dns.servers has no usable address for the negotiated IP families")
	}
	var result []network.DNSRule
	seen := map[string]bool{}
	add := func(addrs []netip.Addr, names []string, catchAll bool) {
		if len(addrs) == 0 {
			return
		}
		var matches []string
		if catchAll {
			matches = append(matches, "")
		}
		for _, raw := range names {
			if d := domain(raw); d != "" && !seen[d] {
				matches = append(matches, d)
				seen[d] = true
			}
		}
		if len(matches) > 0 {
			result = append(result, network.DNSRule{Servers: addrs, Domains: matches})
		}
	}
	for _, rule := range rules {
		addrs := base
		if len(rule.Servers) > 0 && len(s.Servers) == 0 {
			addrs = available(cfg, rule.Servers)
		}
		add(addrs, rule.Domains, false)
	}
	if full && len(base) == 0 && s.Mode == "full" {
		return nil, errors.New("full DNS requires a general DNS server from FortiGate or dns.servers")
	}
	add(base, domains, full)
	if len(result) == 0 && (!auto || len(s.Domains) > 0 || len(s.Servers) > 0) {
		return nil, errors.New("split DNS requires both DNS servers and domains from FortiGate or YAML (dns.servers, dns.domains), or select dns.mode: full")
	}
	if len(result) > 64 || len(seen) > 256 {
		return nil, errors.New("too many VPN DNS rules or suffixes")
	}
	return result, nil
}
