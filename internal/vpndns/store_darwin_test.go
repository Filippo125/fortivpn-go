//go:build darwin && cgo

package vpndns

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Filippo125/fortivpn-go/internal/network"
)

func TestNativePropertyList(t *testing.T) {
	rules := []network.DNSRule{
		{Servers: []netip.Addr{netip.MustParseAddr("10.1.0.53")}, Domains: []string{"", "corp.test"}},
		{Servers: []netip.Addr{netip.MustParseAddr("2001:db8::53")}, Domains: []string{"lab.test"}},
	}
	data := propertyList(rules)
	if bytes.Equal(data, propertyList(rules)) || bytes.Count(data, []byte("State:/Network/Service/fortivpn-")) != 2 || bytes.Count(data, []byte("<integer>100</integer>")) != 3 || !bytes.Contains(data, []byte("<string></string>")) || !bytes.Contains(data, []byte("<string>2001:db8::53</string>")) {
		t.Fatalf("unexpected DNS keys or match orders: %s", data)
	}
	changes, err := decodeChanges(data)
	if err != nil {
		t.Fatal(err)
	}
	releaseChanges(changes)
}

// Opt-in for privileged macOS runners. This only touches a random name under
// .invalid, never the default resolver, and makes no network requests.
func TestMacOSSessionResolver(t *testing.T) {
	if os.Getenv("FORTIVPN_TEST_DNS") != "1" {
		t.Skip("requires explicit opt-in and root")
	}
	suffix := "fortivpn-" + strings.ToLower(rand.Text()) + ".invalid"
	waitFor := func(present bool) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for {
			data, err := exec.Command("/usr/sbin/scutil", "--dns").Output()
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(suffix)) == present {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("resolver presence for %s did not become %v", suffix, present)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	opts := Settings{Mode: "split", Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Domains: []string{suffix}}
	restore, err := opts.Configure(io.Discard)(&network.Config{IPv4: &network.IPConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	waitFor(true)
	restore()
	waitFor(false)
}
