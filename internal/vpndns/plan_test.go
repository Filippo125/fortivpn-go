package vpndns

import (
	"io"
	"net/netip"
	"reflect"
	"testing"

	"github.com/Filippo125/fortivpn-go/internal/network"
)

func TestPlans(t *testing.T) {
	v4 := netip.MustParseAddr("10.0.0.53")
	v6 := netip.MustParseAddr("2001:db8::53")
	other := netip.MustParseAddr("10.0.99.53")
	rule := func(server netip.Addr, names ...string) network.DNSRule {
		return network.DNSRule{Servers: []netip.Addr{server}, Domains: names}
	}
	default4 := []network.Route{{Destination: netip.MustParsePrefix("0.0.0.0/0")}}
	test := func(name string, c network.Config, s Settings, want ...network.DNSRule) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			got, err := plan(&c, s)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, %v, want %#v", got, err, want)
			}
		})
	}
	cfg := network.Config{IPv4: &network.IPConfig{}, DNS: []netip.Addr{v4, v6, v4}, Routes4: default4}
	test("auto full", cfg, Settings{}, rule(v4, ""))
	test("off", cfg, Settings{Mode: "off"})
	cfg.Routes4 = []network.Route{{Destination: netip.MustParsePrefix("0.0.0.0/1")}, {Destination: netip.MustParsePrefix("128.0.0.0/1")}}
	test("two halves", cfg, Settings{}, rule(v4, ""))
	cfg.Routes4 = cfg.Routes4[:1]
	test("no domains on split", cfg, Settings{})
	cfg.Domains = []string{"Corp.Test.", "corp.test", ".", "bad\nname"}
	test("auto split", cfg, Settings{}, rule(v4, "corp.test"))
	cfg.SplitDNS = []network.DNSRule{rule(other, "app.test", "corp.test"), {Domains: []string{"other.test"}}}
	cfg.Routes4 = default4
	test("explicit split", cfg, Settings{}, rule(other, "app.test", "corp.test"), rule(v4, "other.test"))
	test("manual servers", cfg, Settings{Servers: []netip.Addr{v4}}, rule(v4, "app.test", "corp.test"), rule(v4, "other.test"))
	test("manual domains", cfg, Settings{Domains: []string{"example.org"}}, rule(v4, "example.org"))
	test("explicit full", cfg, Settings{Mode: "full"}, rule(other, "app.test", "corp.test"), rule(v4, "other.test"), rule(v4, ""))
	cfg = network.Config{IPv6: &network.IPConfig{}}
	test("IPv6 override", cfg, Settings{Mode: "split", Servers: []netip.Addr{v4, v6}, Domains: []string{"x.test"}}, rule(v6, "x.test"))
	test("no DNS", cfg, Settings{})
	for _, s := range []Settings{{Mode: "full"}, {Mode: "split", Servers: []netip.Addr{v6}}, {Mode: "full", Servers: []netip.Addr{v4}}, {Domains: []string{"."}}} {
		if _, err := plan(&cfg, s); err == nil {
			t.Errorf("accepted incomplete or invalid %+v", s)
		}
	}
	if restore, err := (Settings{Mode: "off"}).Configure(io.Discard)(&cfg); err != nil || restore != nil {
		t.Fatal("off should skip DNS")
	}
}
