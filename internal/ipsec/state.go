package ipsec

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/Filippo125/fortivpn-go/internal/network"
	"github.com/Filippo125/fortivpn-go/internal/session"
	"github.com/strongswan/govici/vici"
)

func text(m *vici.Message, key string) string   { v, _ := m.Get(key).(string); return v }
func list(m *vici.Message, key string) []string { v, _ := m.Get(key).([]string); return v }

func (s *connection) readState(messages []*vici.Message) (session.Info, error) {
	b, name := s.backend, s.name
	const maxNegotiatedRoutes = 32
	for _, message := range messages {
		sa, ok := message.Get(name).(*vici.Message)
		if !ok || text(sa, "state") != "ESTABLISHED" {
			continue
		}
		expectedHost := b.options.Gateway.String()
		if b.relay != nil {
			expectedHost = "127.0.0.1"
		}
		if text(sa, "remote-id") != b.options.RemoteID || text(sa, "remote-host") != expectedHost {
			return session.Info{}, errors.New("negotiated IPsec peer differs from the requested gateway")
		}
		cfg := &network.Config{}
		for _, raw := range list(sa, "local-vips") {
			addr, err := netip.ParseAddr(raw)
			if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
				return session.Info{}, errors.New("invalid IPsec virtual address")
			}
			ip := &network.IPConfig{Address: netip.PrefixFrom(addr, addr.BitLen())}
			if addr.Is4() {
				if cfg.IPv4 != nil {
					return session.Info{}, errors.New("multiple IPv4 virtual addresses are unsupported")
				}
				cfg.IPv4 = ip
			} else {
				if cfg.IPv6 != nil {
					return session.Info{}, errors.New("multiple IPv6 virtual addresses are unsupported")
				}
				cfg.IPv6 = ip
			}
		}
		if cfg.IPv4 == nil || (b.options.IPMode == network.IPModeDualStack && cfg.IPv6 == nil) {
			return session.Info{}, errors.New("gateway did not install the requested IPsec address families")
		}
		if b.options.IPMode == network.IPModeIPv4 && cfg.IPv6 != nil {
			return session.Info{}, errors.New("unexpected IPv6 allocation")
		}
		children, ok := sa.Get("child-sas").(*vici.Message)
		if !ok {
			return session.Info{}, errors.New("no installed IPsec child SAs")
		}
		samples := make(map[string]session.Stats)
		for i, proposed := range b.childSelectors() {
			proposal := netip.MustParsePrefix(proposed)
			found := false
			for _, key := range children.Keys() {
				child, ok := children.Get(key).(*vici.Message)
				if !ok || text(child, "name") != childName(name, i) {
					continue
				}
				state := text(child, "state")
				if state != "INSTALLED" && state != "REKEYING" && state != "REKEYED" {
					continue
				}
				if samples != nil {
					if sample, ok := childStats(child); ok {
						samples[key] = sample
					} else {
						// Ignore the entire sample rather than losing the previous
						// counters for one child and counting it twice next time.
						samples = nil
					}
				}
				// During a rekey, count both children but use the first
				// matching SA for the negotiated route set as before.
				if found {
					continue
				}
				if text(child, "mode") != "TUNNEL" || text(child, "protocol") != "ESP" || text(child, "encap") != "yes" {
					return session.Info{}, errors.New("IPsec child is not an ESP tunnel using NAT-T")
				}
				vip := cfg.IPv4
				if proposal.Addr().Is6() {
					vip = cfg.IPv6
				}
				locals := list(child, "local-ts")
				if len(locals) != 1 || vip == nil || locals[0] != vip.Address.String() {
					return session.Info{}, errors.New("IPsec local selector does not match the assigned address")
				}
				remotes := list(child, "remote-ts")
				if len(remotes) == 0 {
					return session.Info{}, errors.New("missing IPsec remote selectors")
				}
				for _, raw := range remotes {
					p, err := netip.ParsePrefix(raw)
					if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.Addr().IsMulticast() || p.Addr().Is6() != proposal.Addr().Is6() {
						return session.Info{}, errors.New("invalid negotiated IPsec remote selector")
					}
					if p.Bits() != 0 && p.Addr().Is4() && p.Contains(b.options.Gateway) {
						return session.Info{}, errors.New("negotiated IPsec route contains the gateway")
					}
					if p.Bits() != 0 && b.options.Transport == "tcp" && p.Addr().Is4() && p.Contains(netip.MustParseAddr("127.0.0.1")) {
						return session.Info{}, errors.New("negotiated IPsec route contains the TCP loopback relay")
					}
					route := network.Route{Destination: p}
					if p.Addr().Is4() {
						cfg.Routes4 = appendRoute(cfg.Routes4, route)
					} else {
						cfg.Routes6 = appendRoute(cfg.Routes6, route)
					}
					if len(cfg.Routes4)+len(cfg.Routes6) > maxNegotiatedRoutes {
						return session.Info{}, errors.New("gateway negotiated too many IPsec routes")
					}
				}
				found = true
			}
			if !found {
				return session.Info{}, fmt.Errorf("IPsec child %d is not installed", i)
			}
		}
		s.traffic.observe(samples)
		readDNS(sa, cfg)
		return session.Info{Gateway: b.options.Gateway.String(), Config: cfg}, nil
	}
	return session.Info{}, errors.New("no established IPsec session")
}
func appendRoute(routes []network.Route, r network.Route) []network.Route {
	for _, v := range routes {
		if v == r {
			return routes
		}
	}
	return append(routes, r)
}

// The patched VICI list-sas carries only the DNS attributes of this IKE_SA.
// Addresses are binary. RFC 8598 domain names use DNS presentation format.
func readDNS(sa *vici.Message, cfg *network.Config) {
	for _, family := range []struct {
		key  string
		size int
		ip   *network.IPConfig
	}{
		{"fortivpn-dns4", 4, cfg.IPv4}, {"fortivpn-dns6", 16, cfg.IPv6},
	} {
		if family.ip == nil {
			continue
		}
		for _, value := range list(sa, family.key) {
			if len(value) != family.size {
				continue
			}
			if addr, ok := netip.AddrFromSlice([]byte(value)); ok && addr.IsGlobalUnicast() && !addr.Is4In6() && !slices.Contains(cfg.DNS, addr) {
				cfg.DNS = append(cfg.DNS, addr)
			}
		}
	}
	for _, value := range list(sa, "fortivpn-suffix") {
		cfg.Domains = append(cfg.Domains, network.DNSDomains(value)...)
	}
	// RFC 8598 section 2 limits INTERNAL_DNS_DOMAIN to split tunnels.
	if cfg.HasDefaultRoute() {
		return
	}
	var split network.DNSRule
	for _, key := range []string{"fortivpn-domains", "fortivpn-split"} {
		for _, value := range list(sa, key) {
			split.Domains = append(split.Domains, network.DNSDomains(value)...)
		}
	}
	if len(split.Domains) > 0 {
		cfg.SplitDNS = []network.DNSRule{split}
	}
}
