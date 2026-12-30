// Package network contains the family-neutral VPN network model.
package network

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type IPMode string

const (
	IPModeAuto      IPMode = "auto"
	IPModeIPv4      IPMode = "ipv4"
	IPModeIPv6      IPMode = "ipv6"
	IPModeDualStack IPMode = "dual"
)

type IPConfig struct {
	Address netip.Prefix
	Gateway netip.Addr
}

type Route struct {
	Destination netip.Prefix
	Gateway     netip.Addr
}

func (r Route) String() string {
	if r.Gateway.IsValid() {
		return fmt.Sprintf("%s via %s", r.Destination, r.Gateway)
	}
	return r.Destination.String()
}

type TunnelMethod string

// DNSRule binds suffixes to their own resolver set. Empty Servers uses DNS.
type DNSRule struct {
	Servers []netip.Addr
	Domains []string
}

type Config struct {
	IPv4 *IPConfig
	IPv6 *IPConfig

	DNS      []netip.Addr
	Domains  []string
	SplitDNS []DNSRule

	Routes4 []Route
	Routes6 []Route

	MTU           int
	TunnelMethods []TunnelMethod
}

func (c *Config) Empty() bool {
	return c.IPv4 == nil && c.IPv6 == nil && len(c.DNS) == 0 && len(c.Domains) == 0 && len(c.SplitDNS) == 0 &&
		len(c.Routes4) == 0 && len(c.Routes6) == 0 && c.MTU == 0 && len(c.TunnelMethods) == 0
}

// ForIPMode returns a copy of c restricted to the requested address family.
// Auto preserves all configuration supplied by the gateway, while DualStack
// rejects an allocation that does not contain both address families.
func (c *Config) ForIPMode(mode IPMode) (*Config, error) {
	if c == nil {
		return nil, errors.New("network configuration is nil")
	}
	selected := *c
	switch mode {
	case IPModeAuto:
		return &selected, nil
	case IPModeIPv4:
		if c.IPv4 == nil {
			return nil, errors.New("gateway did not assign an IPv4 address")
		}
		selected.IPv6 = nil
		selected.Routes6 = nil
		selected.selectDNS(c, false)
		return &selected, nil
	case IPModeIPv6:
		if c.IPv6 == nil {
			return nil, errors.New("gateway did not assign an IPv6 address")
		}
		selected.IPv4 = nil
		selected.Routes4 = nil
		selected.selectDNS(c, true)
		return &selected, nil
	case IPModeDualStack:
		if c.IPv4 == nil || c.IPv6 == nil {
			return nil, errors.New("gateway did not assign both IPv4 and IPv6 addresses")
		}
		return &selected, nil
	default:
		return nil, fmt.Errorf("unsupported IP mode %q", mode)
	}
}

func filterAddrs(addrs []netip.Addr, ipv6 bool) []netip.Addr {
	selected := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IsValid() && addr.Is6() == ipv6 {
			selected = append(selected, addr)
		}
	}
	return selected
}

func (c *Config) selectDNS(src *Config, ipv6 bool) {
	c.DNS = filterAddrs(src.DNS, ipv6)
	c.SplitDNS = nil
	for _, rule := range src.SplitDNS {
		if len(rule.Servers) > 0 {
			rule.Servers = filterAddrs(rule.Servers, ipv6)
			if len(rule.Servers) == 0 {
				continue
			}
		}
		c.SplitDNS = append(c.SplitDNS, rule)
	}
}

// AllDNS retains the flat server list used by the SSL tunnel handshake.
func (c *Config) AllDNS() []netip.Addr {
	servers := slices.Clone(c.DNS)
	for _, rule := range c.SplitDNS {
		for _, server := range rule.Servers {
			if !slices.Contains(servers, server) {
				servers = append(servers, server)
			}
		}
	}
	return servers
}

func DNSDomains(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == 0
	})
}

// HasDefaultRoute recognizes a default selector and the equivalent pair of /1 routes.
func (c *Config) HasDefaultRoute() bool {
	return fullRoute(c.Routes4) || fullRoute(c.Routes6)
}

func fullRoute(routes []Route) bool {
	var low, high bool
	for _, r := range routes {
		switch r.Destination.Bits() {
		case 0:
			return true
		case 1:
			if r.Destination.Addr().IsUnspecified() {
				low = true
			} else {
				high = true
			}
		}
	}
	return low && high
}
