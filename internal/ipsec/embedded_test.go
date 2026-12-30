//go:build fortivpn_embedded && (darwin || linux)

package ipsec

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Filippo125/fortivpn-go/internal/ipsec/embedded"
)

// This opt-in test creates an empty tunnel interface and checks the daemon over its
// private VICI socket. It never loads credentials or contacts a VPN gateway.
func TestEmbeddedCharonVICI(t *testing.T) {
	if os.Getenv("FORTIVPN_TEST_EMBEDDED") != "1" {
		t.Skip("requires explicit opt-in and root for the tunnel interface")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	d, err := embedded.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, transport := range []string{"udp", "tcp"} {
		if err := CheckDaemon(ctx, d.Socket, transport); err != nil {
			t.Fatal(err)
		}
	}
	ctl := socketControl{path: d.Socket}
	m, err := ctl.call(ctx, "stats", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("loaded plugins:", list(m, "plugins"))
	b, err := New(Options{
		Gateway: options().Gateway, RemoteID: "vpn.example.test", Username: "test", Password: "test", PSK: "test",
		IPMode: options().IPMode, SocketPath: d.Socket, IKELifetime: 86400, ESPLifetime: 43200,
		IKEProposals: []string{"aes256gcm16-prfsha384-ecp384", "aes256gcm16-prfsha384-ecp521"},
		ESPProposals: []string{"aes256gcm16-ecp384"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.call(ctx, "load-conn", b.config("test")); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.call(ctx, "unload-conn", map[string]any{"name": "test"}); err != nil {
		t.Fatal(err)
	}
}
